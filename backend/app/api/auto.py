from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session, joinedload

from ..models import Vulnerability, get_db
from ..schemas import (
    AUTO_SEVERITIES,
    AutoCompletedListOut,
    AutoStartIn,
    AutoStatusOut,
)
from ..services import custom_artifacts, paths
from ..services.live_log import live_log
from ..services.pipeline import pipeline_manager
from ..services.pipeline.util import poc_has_enten_pair

router = APIRouter(prefix="/api/auto", tags=["auto"])


def _normalize_severities(raw: list[str] | None) -> list[str]:
    allowed = {str(s).strip().lower() for s in (raw or []) if str(s).strip()}
    return [sev for sev in AUTO_SEVERITIES if sev in allowed]


def _normalize_custom_names(raw: list[str] | None) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for n in raw or []:
        name = str(n).strip().lower()
        if not name or name in seen:
            continue
        if not custom_artifacts.get_template(name):
            raise HTTPException(400, f"自定义模版不存在：{name}")
        seen.add(name)
        out.append(name)
    return out


def _count_backfill_pending(
    db: Session,
    *,
    sev_set: set[str],
    produce_enten: bool,
    custom_names: list[str],
) -> int:
    from ..models import AppSettings
    from ..services import ai_tools

    row = db.query(AppSettings).first()
    tools_on = bool(row and getattr(row, "tools_builder_enabled", False))
    if not produce_enten and not tools_on and not custom_names:
        return 0

    vulns = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.job))
        .filter(Vulnerability.status == "completed")
        .all()
    )
    n = 0
    for v in vulns:
        if v.job and v.job.mode in ("closed_source", "benchmark"):
            continue
        if (v.severity or "").strip().lower() not in sev_set:
            continue
        if produce_enten and not poc_has_enten_pair(paths.exp_dir(v.job_id, v.id)):
            n += 1
            continue
        if tools_on and ai_tools.needs_tools_builder(v.job_id, v.id):
            n += 1
            continue
        for name in custom_names:
            tpl = custom_artifacts.get_template(name)
            if not tpl:
                continue
            if not custom_artifacts.custom_single_file_present_for_vuln(
                v.job_id, v.id, tpl.name, tpl.ext
            ):
                n += 1
                break
    return n


@router.get("", response_model=AutoStatusOut)
def get_auto_status():
    summary = pipeline_manager.get_auto_summary()
    running = pipeline_manager.is_auto_running()
    stopping = pipeline_manager.is_auto_stopping()
    if summary is not None:
        # 状态接口只带最近 10 条完成记录，完整列表走 /completed 分页
        page = pipeline_manager.list_auto_completed(offset=0, limit=10)
        completed_preview = {
            item["identifier"]: {
                "docker": item["docker"],
                "poc": item["poc"],
                **({"at": item["at"]} if item.get("at") else {}),
            }
            for item in page["items"]
        }
        summary = {
            **summary,
            "running": running,
            "stopping": stopping,
            "completed": completed_preview,
            "completed_total": page["total"],
            "docker_done": page["docker_done"],
            "poc_done": page["poc_done"],
        }
    return AutoStatusOut(running=running, stopping=stopping, summary=summary)


@router.get("/completed", response_model=AutoCompletedListOut)
def list_auto_completed(
    offset: int = Query(0, ge=0),
    limit: int = Query(10, ge=1, le=100),
):
    """分页加载自动模式完成记录（按完成时间倒序）。"""
    return AutoCompletedListOut(**pipeline_manager.list_auto_completed(offset=offset, limit=limit))


@router.post("/start", response_model=AutoStatusOut)
def start_auto(body: AutoStartIn, db: Session = Depends(get_db)):
    """对全局漏洞列表启动自动模式（严重度优先，其次 CVE 新鲜度；运行中新增漏洞也会纳入）。"""
    if pipeline_manager.is_auto_running():
        raise HTTPException(409, "全局自动模式已在运行")
    from ..services.pipeline.benchmark import benchmark_runner

    if benchmark_runner.is_running():
        raise HTTPException(409, "Benchmark 跑分进行中，请先停止后再开自动模式")
    severities = _normalize_severities(body.severities)
    if not severities:
        raise HTTPException(400, "请至少勾选一个严重度")
    custom_names = _normalize_custom_names(body.custom_names)
    produce_enten = bool(body.produce_enten)
    sev_set = set(severities)
    vulns = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.job))
        .filter(Vulnerability.status != "completed")
        .all()
    )
    pending_core = sum(
        1
        for v in vulns
        if not (v.job and v.job.mode in ("closed_source", "benchmark"))
        and (v.severity or "").strip().lower() in sev_set
    )
    pending_backfill = _count_backfill_pending(
        db,
        sev_set=sev_set,
        produce_enten=produce_enten,
        custom_names=custom_names,
    )
    if pending_core == 0 and pending_backfill == 0:
        raise HTTPException(400, "没有符合勾选严重度的待处理或待补产出漏洞")
    labels = "、".join(severities)
    extras = []
    if produce_enten:
        extras.append("Enten")
    from ..models import AppSettings

    settings_row = db.query(AppSettings).first()
    if settings_row and getattr(settings_row, "tools_builder_enabled", False):
        extras.append("Tools")
    if custom_names:
        extras.append("自定义:" + ",".join(custom_names))
    extra_label = f"；补产出：{'、'.join(extras)}" if extras else ""
    live_log.append_auto(
        f"手动启动全局自动模式（严重度：{labels}{extra_label}）",
        source="system",
    )
    if not pipeline_manager.start_auto_pipeline(
        severities=severities,
        produce_enten=produce_enten,
        custom_names=custom_names,
    ):
        raise HTTPException(409, "全局自动模式已在运行")
    return get_auto_status()


@router.post("/stop", response_model=AutoStatusOut)
def stop_auto():
    if not pipeline_manager.is_auto_running() and not pipeline_manager.is_auto_stopping():
        raise HTTPException(409, "自动模式未在运行")
    pipeline_manager.stop_auto_pipeline()
    return get_auto_status()


@router.get("/events")
def get_auto_events(offset: int = 0):
    events, new_offset = live_log.read_auto_events_from(offset)
    return {"offset": new_offset, "events": events}


@router.get("/log")
def get_auto_log(offset: int = 0):
    text, new_offset = live_log.read_auto_from(offset)
    return {"offset": new_offset, "text": text}
