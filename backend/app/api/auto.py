from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session, joinedload

from ..models import Vulnerability, get_db
from ..schemas import (
    AUTO_SEVERITIES,
    AutoCompletedListOut,
    AutoStartIn,
    AutoStatusOut,
)
from ..services.live_log import live_log
from ..services.pipeline import pipeline_manager

router = APIRouter(prefix="/api/auto", tags=["auto"])


def _normalize_severities(raw: list[str] | None) -> list[str]:
    allowed = {str(s).strip().lower() for s in (raw or []) if str(s).strip()}
    return [sev for sev in AUTO_SEVERITIES if sev in allowed]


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
    severities = _normalize_severities(body.severities)
    if not severities:
        raise HTTPException(400, "请至少勾选一个严重度")
    sev_set = set(severities)
    vulns = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.job))
        .filter(Vulnerability.status != "completed")
        .all()
    )
    pending = sum(
        1
        for v in vulns
        if not (v.job and v.job.mode == "closed_source")
        and (v.severity or "").strip().lower() in sev_set
    )
    if pending == 0:
        raise HTTPException(400, "没有符合勾选严重度的待处理漏洞")
    labels = "、".join(severities)
    live_log.append_auto(f"手动启动全局自动模式（严重度：{labels}）", source="system")
    if not pipeline_manager.start_auto_pipeline(severities=severities):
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
