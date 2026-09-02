import asyncio
import io
import json
import os
import tempfile
import threading
import zipfile
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, PlainTextResponse, Response, StreamingResponse
from sqlalchemy import or_
from sqlalchemy.orm import Session, joinedload
from starlette.background import BackgroundTask

from ..config import settings
from ..models import ComponentJob, PhaseRun, SessionLocal, Vulnerability, get_db
from ..schemas import (
    ArtifactContentOut,
    FailureReasonItemOut,
    FailureReasonsOut,
    PocArgMeta,
    PocRunMetaOut,
    PocRunRequest,
    PocScriptMeta,
    RerunRequest,
    VulnAliasesUpdate,
    VulnDownloadRequest,
    VulnInjectOut,
    VulnLogAppendRequest,
    VulnerabilityListOut,
    VulnerabilityOut,
)
from ..services import kb_pack, poc_runner, paths
from ..services.aliases import dumps_aliases, parse_aliases
from ..services.codex_mcp import mcp_allowlist_for
from ..services.codex_runner import codex_runner
from ..services.enten_exp import detect_app_slug, is_exp_file, list_exp_files, pack_relpath
from ..services.live_log import live_log
from ..services.llm_settings import resolve_role_llm_from_db
from ..services.pipeline import pipeline_manager
from ..services.pipeline.util import (
    OPENSOURCE_POC_REQUIRES_DOCKER_MSG,
    has_docker_lab,
)

router = APIRouter(prefix="/api/vulns", tags=["vulns"])

# PoC 展示/下载只保留脚本与配套 payload，排除 README/元数据（避免与 report 重复）
_POC_SCRIPT_EXTS = frozenset(
    {
        ".py",
        ".sh",
        ".bash",
        ".zsh",
        ".js",
        ".ts",
        ".mjs",
        ".cjs",
        ".rb",
        ".pl",
        ".php",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".c",
        ".cpp",
        ".cc",
        ".h",
        ".hpp",
        ".cs",
        ".ps1",
        ".lua",
        ".xml",
        ".sql",
        ".jsp",
        ".asp",
        ".aspx",
    }
)
_POC_SKIP_NAMES = frozenset(
    {"result.json", "env.json", "vuln.json", "failure_reason.md", "memory_update.md"}
)
_POC_SKIP_DIRS = frozenset({"logs", "__pycache__", ".git", "node_modules", "_memory"})


def _is_poc_script(path: Path, root: Path) -> bool:
    if not path.is_file():
        return False
    rel_parts = path.relative_to(root).parts
    if any(part in _POC_SKIP_DIRS for part in rel_parts):
        return False
    if path.name in _POC_SKIP_NAMES or path.name.startswith("."):
        return False
    return path.suffix.lower() in _POC_SCRIPT_EXTS


def _list_poc_scripts(root: Path) -> list[Path]:
    return sorted(p for p in root.rglob("*") if _is_poc_script(p, root))


def _zip_files(files: list[tuple[str, Path]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for arcname, path in files:
            zf.write(path, arcname)
    return buf.getvalue()


def _vuln_out(row: Vulnerability) -> VulnerabilityOut:
    out = VulnerabilityOut.model_validate(row)
    out.aliases = parse_aliases(row.aliases)
    out.job_mode = row.job.mode if row.job else None
    phase_runs = list(row.phase_runs or [])
    out.docker_session = pipeline_manager.find_docker_session(
        job_id=row.job_id,
        vuln_id=row.id,
        phase_runs=phase_runs,
    )
    out.poc_session = pipeline_manager.find_poc_session(
        job_id=row.job_id,
        vuln_id=row.id,
        phase_runs=phase_runs,
    )
    return out


@router.get("", response_model=list[VulnerabilityListOut])
def list_vulns(
    q: str | None = Query(
        None,
        description="自由文本模糊搜索，匹配 identifier / title / summary / component / aliases",
    ),
    db: Session = Depends(get_db),
):
    """列表接口只返回侧栏所需字段，避免对每条漏洞扫描 live.events / 序列化 phase_runs。"""
    query = db.query(Vulnerability).options(
        joinedload(Vulnerability.docker_env),
        joinedload(Vulnerability.job),
    )
    # 排除 Benchmark 克隆漏洞，避免污染主列表
    query = query.join(Vulnerability.job).filter(ComponentJob.mode != "benchmark")
    if q and q.strip():
        term = f"%{q.strip()}%"
        query = query.filter(
            or_(
                Vulnerability.identifier.ilike(term),
                Vulnerability.title.ilike(term),
                Vulnerability.summary.ilike(term),
                Vulnerability.component.ilike(term),
                Vulnerability.aliases.ilike(term),
            )
        )
    rows = query.order_by(Vulnerability.id.desc()).all()
    return [
        VulnerabilityListOut(
            id=r.id,
            job_id=r.job_id,
            identifier=r.identifier,
            title=r.title,
            summary=r.summary,
            component=r.component,
            vuln_type=r.vuln_type,
            severity=r.severity,
            aliases=parse_aliases(r.aliases),
            status=r.status,
            updated_at=r.updated_at,
            target_url=r.docker_env.target_url if r.docker_env else None,
            runtime=r.docker_env.runtime if r.docker_env else None,
            job_mode=r.job.mode if r.job else None,
        )
        for r in rows
    ]


def _kb_zip_response(
    rows: list[Vulnerability],
    filename: str,
    *,
    docker: bool = True,
    exp: bool = True,
    docs: bool = True,
) -> Response:
    if not rows:
        raise HTTPException(404, "no downloadable artifacts")
    parts = kb_pack.normalize_export_options(docker=docker, exp=exp, docs=docs)
    fd, tmp_path = tempfile.mkstemp(suffix=".zip", prefix="autopoc-kb-")
    os.close(fd)
    path = Path(tmp_path)
    try:
        kb_pack.zip_kb_entries_to_path(rows, path, root_prefix="kb", parts=parts)
    except Exception:
        path.unlink(missing_ok=True)
        raise
    if not path.is_file() or path.stat().st_size == 0:
        path.unlink(missing_ok=True)
        raise HTTPException(404, "no downloadable artifacts")
    return FileResponse(
        path,
        media_type="application/zip",
        filename=filename,
        background=BackgroundTask(lambda: path.unlink(missing_ok=True)),
    )


@router.get("/download/completed")
def download_completed_packs(
    docker: bool = Query(True, description="是否导出 docker 靶场（体积可能很大）"),
    exp: bool = Query(True, description="是否导出 Enten exp"),
    docs: bool = Query(True, description="是否导出闭源 docs"),
    db: Session = Depends(get_db),
):
    """一键打包全部 completed 为可提交的 kb/{slug}/ 知识库布局。"""
    rows = kb_pack.load_completed_vulns_for_export(db)
    return _kb_zip_response(rows, "autopoc-kb-completed.zip", docker=docker, exp=exp, docs=docs)


@router.post("/download")
def download_batch_packs(body: VulnDownloadRequest, db: Session = Depends(get_db)):
    """批量打包指定漏洞为 kb/{slug}/ 布局。"""
    rows = (
        db.query(Vulnerability)
        .options(
            joinedload(Vulnerability.artifact),
            joinedload(Vulnerability.job),
            joinedload(Vulnerability.docker_env),
        )
        .filter(Vulnerability.id.in_(body.ids))
        .all()
    )
    by_id = {r.id: r for r in rows}
    ordered = [by_id[i] for i in body.ids if i in by_id]
    if not ordered:
        raise HTTPException(404, "vulnerabilities not found")
    return _kb_zip_response(
        ordered,
        f"autopoc-kb-selected-{len(ordered)}.zip",
        docker=body.docker,
        exp=body.exp,
        docs=body.docs,
    )


@router.get("/{vuln_id}/download")
def download_vuln_pack(
    vuln_id: int,
    docker: bool = Query(True, description="是否导出 docker 靶场（体积可能很大）"),
    exp: bool = Query(True, description="是否导出 Enten exp"),
    docs: bool = Query(True, description="是否导出闭源 docs"),
    db: Session = Depends(get_db),
):
    """打包单个漏洞为 kb/{slug}/ 布局（开源可选 docker；闭源可选 docs）。"""
    row = (
        db.query(Vulnerability)
        .options(
            joinedload(Vulnerability.artifact),
            joinedload(Vulnerability.job),
            joinedload(Vulnerability.docker_env),
        )
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not row:
        raise HTTPException(404, "vulnerability not found")
    slug = kb_pack.slug_for_vuln(row)
    return _kb_zip_response(
        [row], f"autopoc-kb-{slug}.zip", docker=docker, exp=exp, docs=docs
    )


@router.get("/{vuln_id}", response_model=VulnerabilityOut)
def get_vuln(vuln_id: int, db: Session = Depends(get_db)):
    row = (
        db.query(Vulnerability)
        .options(
            joinedload(Vulnerability.docker_env),
            joinedload(Vulnerability.artifact),
            joinedload(Vulnerability.phase_runs),
            joinedload(Vulnerability.job),
        )
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not row:
        raise HTTPException(404, "vulnerability not found")
    return _vuln_out(row)


@router.patch("/{vuln_id}", response_model=VulnerabilityOut)
def patch_vuln(vuln_id: int, body: VulnAliasesUpdate, db: Session = Depends(get_db)):
    row = (
        db.query(Vulnerability)
        .options(
            joinedload(Vulnerability.docker_env),
            joinedload(Vulnerability.artifact),
            joinedload(Vulnerability.phase_runs),
            joinedload(Vulnerability.job),
        )
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not row:
        raise HTTPException(404, "vulnerability not found")
    cleaned = parse_aliases(body.aliases)
    for a in cleaned:
        if len(a) > 256:
            raise HTTPException(400, "alias too long")
    row.aliases = dumps_aliases(cleaned)
    db.commit()
    row = (
        db.query(Vulnerability)
        .options(
            joinedload(Vulnerability.docker_env),
            joinedload(Vulnerability.artifact),
            joinedload(Vulnerability.phase_runs),
            joinedload(Vulnerability.job),
        )
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    assert row is not None
    return _vuln_out(row)


@router.post("/{vuln_id}/reset", response_model=VulnerabilityOut)
def reset_vuln(vuln_id: int, db: Session = Depends(get_db)):
    """恢复为初始状态：清本漏洞产物/容器/阶段记录，status=discovered。

    不删除组件 Memory（data/memory/）；闭源保留外部靶场地址。
    用于完整重跑 docker + poc（或闭源仅 poc）。
    """
    from ..services.vuln_reset import VulnResetError, reset_vuln_to_initial

    try:
        reset_vuln_to_initial(db, vuln_id)
    except VulnResetError as exc:
        raise HTTPException(exc.status_code, exc.message) from exc
    return get_vuln(vuln_id, db)


@router.delete("/{vuln_id}", status_code=204)
def delete_vuln(vuln_id: int, db: Session = Depends(get_db)):
    """手动删除漏洞建档（含 docker/artifact 记录与磁盘目录）。discover 重跑不会自动删除。"""
    import shutil

    from ..services import paths
    from ..services.docker_service import docker_service

    row = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.docker_env))
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not row:
        raise HTTPException(404, "vulnerability not found")

    job_id = row.job_id
    ident = row.identifier
    env = row.docker_env
    if env and env.container_id:
        try:
            if docker_service.ping() and docker_service.is_autopoc_container(env.container_id):
                docker_service.remove(env.container_id, force=True)
        except Exception:  # noqa: BLE001
            pass

    disk = paths.vuln_dir(job_id, vuln_id)
    db.delete(row)
    db.commit()
    if disk.exists():
        shutil.rmtree(disk, ignore_errors=True)
    live_log.append(job_id, f"用户删除漏洞 {ident} (id={vuln_id})", source="system")
    return Response(status_code=204)


@router.get("/{vuln_id}/log")
def get_vuln_log(vuln_id: int, offset: int = 0, db: Session = Depends(get_db)):
    row = db.get(Vulnerability, vuln_id)
    if not row:
        raise HTTPException(404, "vulnerability not found")
    text, new_offset = live_log.read_vuln_from(row.job_id, vuln_id, offset)
    return {"offset": new_offset, "text": text}


@router.get("/{vuln_id}/events")
def get_vuln_events(vuln_id: int, offset: int = 0, db: Session = Depends(get_db)):
    row = db.get(Vulnerability, vuln_id)
    if not row:
        raise HTTPException(404, "vulnerability not found")
    events, new_offset = live_log.read_vuln_events_from(row.job_id, vuln_id, offset)
    return {"offset": new_offset, "events": events}


def _resolve_idle_inject_phase(row: Vulnerability) -> str | None:
    """空闲时选择接续阶段：优先有 session 的最近阶段。"""
    is_closed = bool(row.job and row.job.mode == "closed_source")
    phase_runs = list(row.phase_runs or [])
    docker_sess = None
    if not is_closed:
        docker_sess = pipeline_manager.find_docker_session(
            job_id=row.job_id, vuln_id=row.id, phase_runs=phase_runs
        )
    poc_sess = pipeline_manager.find_poc_session(
        job_id=row.job_id, vuln_id=row.id, phase_runs=phase_runs
    )
    status = row.status or ""

    if is_closed:
        return "poc" if poc_sess else None

    if status == "docker_building":
        return "docker" if docker_sess else None
    if status in ("poc_running", "pending_review", "review_rejected"):
        return "poc" if poc_sess else ("docker" if docker_sess else None)
    if status == "docker_ready":
        if poc_sess:
            return "poc"
        return "docker" if docker_sess else None

    # completed / failed / discovered / queued / skipped：取最近带 session 的阶段
    latest_docker = max(
        (r.id for r in phase_runs if r.phase == "docker" and r.codex_session),
        default=0,
    )
    latest_poc = max(
        (r.id for r in phase_runs if r.phase == "poc" and r.codex_session),
        default=0,
    )
    if latest_poc and latest_poc >= latest_docker:
        return "poc"
    if latest_docker:
        return "docker"
    if poc_sess:
        return "poc"
    if docker_sess:
        return "docker"
    return None


@router.post("/{vuln_id}/inject", response_model=VulnInjectOut)
def inject_vuln_message(
    vuln_id: int, body: VulnLogAppendRequest, db: Session = Depends(get_db)
):
    """人工向 Codex 发消息：仅注入用户原文（无阶段提示词 / 无包装上下文）。"""
    row = (
        db.query(Vulnerability)
        .options(
            joinedload(Vulnerability.job),
            joinedload(Vulnerability.docker_env),
            joinedload(Vulnerability.phase_runs),
        )
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not row:
        raise HTTPException(404, "vulnerability not found")
    text = body.text.strip()
    if not text:
        raise HTTPException(400, "text is required")

    # (a) Codex 运行中：打断并 resume 注入用户原文
    if codex_runner.inject_user_message(vuln_id, text):
        live_log.append_vuln(
            row.job_id,
            vuln_id,
            text,
            source="user",
        )
        return VulnInjectOut(ok=True, mode="inject", message="已注入当前 Codex")

    # 阶段仍标 running 但 registry 无活跃进程：避免再开第二会话
    active_phase = pipeline_manager._vuln_has_active_phase(db, vuln_id)
    if active_phase:
        raise HTTPException(
            409,
            f"阶段 {active_phase} 仍在运行但无法注入（请稍后重试，或停止后接续）",
        )

    # (b) 空闲：轻量 resume，prompt 仅为用户消息（不重跑阶段提示词）
    phase = _resolve_idle_inject_phase(row)
    if not phase:
        raise HTTPException(400, "无可接续的 Codex session，请先运行 docker / poc")

    phase_runs = list(row.phase_runs or [])
    if phase == "docker":
        session_id = pipeline_manager.find_docker_session(
            job_id=row.job_id, vuln_id=row.id, phase_runs=phase_runs
        )
        cwd = paths.docker_dir(row.job_id, row.id)
        timeout = settings.codex_timeout_docker
    else:
        session_id = pipeline_manager.find_poc_session(
            job_id=row.job_id, vuln_id=row.id, phase_runs=phase_runs
        )
        cwd = paths.poc_dir(row.job_id, row.id)
        timeout = settings.codex_timeout_poc
    if not session_id:
        raise HTTPException(400, "无可接续的 Codex session，请先运行 docker / poc")

    job_id = int(row.job_id)
    identifier = str(row.identifier)
    is_closed = bool(row.job and getattr(row.job, "mode", None) == "closed_source")
    runtime = None if is_closed else (row.docker_env.runtime if row.docker_env else None)
    chat_mcp = mcp_allowlist_for(phase=phase, runtime=runtime)
    live_log.append_vuln(job_id, vuln_id, text, source="user")

    def _chat_resume() -> None:
        try:
            # chat_only：不触碰漏洞 status；答完即结束，不续跑阶段 Goals
            codex_runner.run(
                text,
                cwd=cwd,
                timeout=timeout,
                session_id=session_id,
                job_id=job_id,
                vuln_id=vuln_id,
                stream_label=f"{phase}:{identifier}:chat",
                llm=resolve_role_llm_from_db("worker"),
                chat_only=True,
                mcp_allowlist=chat_mcp,
            )
        except Exception as exc:  # noqa: BLE001
            live_log.append_vuln(
                job_id,
                vuln_id,
                f"用户接续对话失败：{exc}",
                source="user",
                level="ERROR",
            )

    threading.Thread(
        target=_chat_resume,
        daemon=True,
        name=f"vuln-chat:{vuln_id}",
    ).start()
    return VulnInjectOut(
        ok=True,
        mode="resume",
        phase=phase,
        message=f"已接续 {phase} session（仅用户消息）",
    )


@router.get("/{vuln_id}/log/tail", response_class=PlainTextResponse)
def get_vuln_log_tail(vuln_id: int, db: Session = Depends(get_db)):
    row = db.get(Vulnerability, vuln_id)
    if not row:
        raise HTTPException(404, "vulnerability not found")
    return live_log.tail_vuln(row.job_id, vuln_id)


@router.get("/{vuln_id}/stream")
async def stream_vuln(vuln_id: int, request: Request, db: Session = Depends(get_db)):
    row = db.get(Vulnerability, vuln_id)
    if not row:
        raise HTTPException(404, "vulnerability not found")
    job_id = row.job_id

    async def event_generator():
        offset = 0
        last_status: str | None = None
        # 客户端保持连接期间一直推送：空闲漏洞也可能随后被手动/自动模式启动，
        # 不能因短暂非 ACTIVE 就 end，否则 logs 需整页刷新才能看到 Codex 输出。
        # 必须在断开 / 服务 reload 时退出，否则会拖住 uvicorn graceful shutdown。
        while True:
            if await request.is_disconnected():
                break
            events, offset = live_log.read_vuln_events_from(job_id, vuln_id, offset)
            for ev in events:
                payload = json.dumps({"type": "event", **ev}, ensure_ascii=False)
                yield f"data: {payload}\n\n"

            with SessionLocal() as session:
                vuln = session.get(Vulnerability, vuln_id)
                if not vuln:
                    break
                status = vuln.status
                error = vuln.error

            if status != last_status:
                last_status = status
                payload = json.dumps(
                    {"type": "status", "status": status, "error": error},
                    ensure_ascii=False,
                )
                yield f"data: {payload}\n\n"

            await asyncio.sleep(0.35)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.post("/{vuln_id}/rerun", response_model=VulnerabilityOut)
def rerun_vuln(vuln_id: int, body: RerunRequest, db: Session = Depends(get_db)):
    row = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.job), joinedload(Vulnerability.docker_env))
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not row:
        raise HTTPException(404, "vulnerability not found")
    if body.phase == "discover":
        raise HTTPException(400, "use job rerun for discover")
    if body.phase not in ("docker", "poc", "review"):
        raise HTTPException(400, "unsupported phase")
    if body.phase == "docker" and row.job and row.job.mode == "closed_source":
        raise HTTPException(400, "闭源漏洞无 Docker 靶场，请直接运行 poc")
    if body.phase == "poc":
        is_closed = bool(row.job and row.job.mode == "closed_source")
        if not is_closed and not has_docker_lab(row.docker_env):
            raise HTTPException(400, OPENSOURCE_POC_REQUIRES_DOCKER_MSG)
    if body.phase == "review":
        row.status = "pending_review"
        row.error = None
        db.commit()
        pipeline_manager.rerun_vuln_phase(vuln_id, "review")
        return get_vuln(vuln_id, db)
    row.status = "queued"
    row.error = None
    db.commit()
    pipeline_manager.rerun_vuln_phase(
        vuln_id, body.phase, resume=body.resume, instruction=body.instruction
    )
    return get_vuln(vuln_id, db)


@router.post("/{vuln_id}/tools-builder", response_model=VulnerabilityOut)
def run_tools_builder(vuln_id: int, db: Session = Depends(get_db)):
    """手动触发 Tools Builder（读 tmp/，演进 data/tools/{tool_name}/；不降级 completed）。"""
    row = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.job))
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not row:
        raise HTTPException(404, "vulnerability not found")
    if row.job and row.job.mode == "benchmark":
        raise HTTPException(400, "Benchmark 克隆漏洞不跑 Tools Builder")
    pipeline_manager.rerun_vuln_phase(vuln_id, "tools_builder")
    return get_vuln(vuln_id, db)


def _poc_root_or_404(row: Vulnerability) -> Path:
    if not row.artifact or not row.artifact.poc_path:
        raise HTTPException(404, "poc missing")
    root = Path(row.artifact.poc_path)
    if not root.is_dir():
        raise HTTPException(404, "poc missing")
    return root


@router.get("/{vuln_id}/poc/run/meta", response_model=PocRunMetaOut)
def get_poc_run_meta(vuln_id: int, db: Session = Depends(get_db)):
    """列出可一键复现的 Python PoC 及其 argparse 参数元数据。"""
    row = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.artifact), joinedload(Vulnerability.docker_env))
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not row:
        raise HTTPException(404, "vulnerability not found")

    target_url = row.docker_env.target_url if row.docker_env else None
    docker_status = row.docker_env.status if row.docker_env else None
    host_port = row.docker_env.host_port if row.docker_env else None
    suggested = poc_runner.build_suggested_defaults(target_url, host_port)

    if not row.artifact or not row.artifact.poc_path:
        return PocRunMetaOut(
            scripts=[],
            target_url=target_url,
            docker_status=docker_status,
            suggested=suggested,
        )

    root = Path(row.artifact.poc_path)
    if not root.is_dir():
        return PocRunMetaOut(
            scripts=[],
            target_url=target_url,
            docker_status=docker_status,
            suggested=suggested,
        )

    scripts: list[PocScriptMeta] = []
    for path in poc_runner.list_python_pocs(root):
        rel = str(path.relative_to(root.resolve())).replace("\\", "/")
        description, args, parse_ok = poc_runner.parse_argparse_script(path)
        scripts.append(
            PocScriptMeta(
                path=rel,
                description=description,
                parse_ok=parse_ok,
                args=[
                    PocArgMeta(
                        name=a["name"],
                        flags=a.get("flags") or [],
                        positional=bool(a.get("positional")),
                        required=bool(a.get("required")),
                        arg_type=a.get("arg_type") or "str",
                        default=a.get("default"),
                        help=a.get("help"),
                        choices=a.get("choices"),
                    )
                    for a in args
                ],
            )
        )
    return PocRunMetaOut(
        scripts=scripts,
        target_url=target_url,
        docker_status=docker_status,
        suggested=suggested,
    )


@router.post("/{vuln_id}/poc/run")
def run_poc(vuln_id: int, body: PocRunRequest, db: Session = Depends(get_db)):
    """在本机执行指定 Python PoC，以 SSE 实时推送 stdout/stderr。"""
    row = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.artifact))
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not row:
        raise HTTPException(404, "vulnerability not found")
    root = _poc_root_or_404(row)

    def event_generator():
        try:
            for ev in poc_runner.iter_poc_events(
                root,
                body.script,
                args=body.args,
                extra_args=body.extra_args,
            ):
                payload = json.dumps(ev, ensure_ascii=False)
                yield f"data: {payload}\n\n"
        except Exception as exc:  # noqa: BLE001
            payload = json.dumps({"type": "error", "message": str(exc)}, ensure_ascii=False)
            yield f"data: {payload}\n\n"

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.get("/{vuln_id}/failure-reasons", response_model=FailureReasonsOut)
def get_failure_reasons(vuln_id: int, db: Session = Depends(get_db)):
    """读取 docker/poc 阶段 conclude 落盘的 failure_reason.md（不存在则省略）。"""
    from ..services import paths
    from ..services.paths import FAILURE_REASON_NAME

    row = db.get(Vulnerability, vuln_id)
    if not row:
        raise HTTPException(404, "vulnerability not found")

    base = paths.vuln_dir(row.job_id, row.id)
    items: list[FailureReasonItemOut] = []
    for phase in ("docker", "poc"):
        path = base / phase / FAILURE_REASON_NAME
        if not path.is_file():
            continue
        items.append(
            FailureReasonItemOut(
                phase=phase,
                path=str(path),
                content=path.read_text(encoding="utf-8", errors="replace"),
            )
        )
    return FailureReasonsOut(items=items)


@router.get("/{vuln_id}/artifacts/{kind}", response_model=ArtifactContentOut)
def get_artifact_content(vuln_id: int, kind: str, db: Session = Depends(get_db)):
    row = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.artifact))
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not row or not row.artifact:
        raise HTTPException(404, "artifact not found")
    art = row.artifact
    if kind == "report":
        path = Path(art.report_path) if art.report_path else None
        if not path or not path.exists():
            raise HTTPException(404, "report missing")
        return ArtifactContentOut(kind=kind, path=str(path), content=path.read_text(encoding="utf-8", errors="replace"))
    if kind == "poc":
        path = Path(art.poc_path) if art.poc_path else None
        if not path or not path.exists():
            raise HTTPException(404, "poc missing")
        files = [
            {
                "path": str(p.relative_to(path)),
                "content": p.read_text(encoding="utf-8", errors="replace")[:100_000],
            }
            for p in _list_poc_scripts(path)
        ]
        return ArtifactContentOut(kind=kind, path=str(path), files=files)
    if kind == "nuclei":
        path = Path(art.nuclei_path) if art.nuclei_path else None
        if not path or not path.exists():
            raise HTTPException(404, "nuclei missing")
        files = []
        for p in sorted(path.glob("*.y*ml")):
            files.append(
                {
                    "path": p.name,
                    "content": p.read_text(encoding="utf-8", errors="replace"),
                }
            )
        return ArtifactContentOut(kind=kind, path=str(path), files=files)
    if kind == "exp":
        path = Path(art.exp_path) if art.exp_path else None
        if not path or not path.exists():
            raise HTTPException(404, "exp missing")
        files = [
            {
                "path": str(p.relative_to(path)).replace("\\", "/"),
                "content": p.read_text(encoding="utf-8", errors="replace")[:100_000],
            }
            for p in list_exp_files(path)
        ]
        return ArtifactContentOut(kind=kind, path=str(path), files=files)
    raise HTTPException(400, "kind must be report|poc|nuclei|exp")


@router.get("/{vuln_id}/phases/{phase_run_id}/log")
def get_phase_log(vuln_id: int, phase_run_id: int, db: Session = Depends(get_db)):
    run = db.get(PhaseRun, phase_run_id)
    if not run:
        raise HTTPException(404, "phase run not found")
    if run.vulnerability_id is not None and run.vulnerability_id != vuln_id:
        raise HTTPException(404, "phase run not found")
    if not run.log_path or not Path(run.log_path).exists():
        raise HTTPException(404, "log missing")
    return PlainTextResponse(Path(run.log_path).read_text(encoding="utf-8", errors="replace"))


@router.get("/{vuln_id}/artifacts/{kind}/download")
def download_artifact_file(
    vuln_id: int,
    kind: str,
    file: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    row = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.artifact))
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not row or not row.artifact:
        raise HTTPException(404, "artifact not found")
    if kind not in {"report", "poc", "nuclei", "exp"}:
        raise HTTPException(400, "kind must be report|poc|nuclei|exp")

    slug = row.identifier.replace("/", "_") or f"vuln-{vuln_id}"

    if kind == "report":
        path = Path(row.artifact.report_path) if row.artifact.report_path else None
        if not path or not path.exists():
            raise HTTPException(404, "report missing")
        return FileResponse(path, filename=f"{slug}-report.md", media_type="text/markdown")

    if kind == "poc":
        base = Path(row.artifact.poc_path) if row.artifact.poc_path else None
        if not base or not base.exists():
            raise HTTPException(404, "poc missing")
        if file:
            target = (base / file).resolve()
            if not str(target).startswith(str(base.resolve())) or not _is_poc_script(target, base):
                raise HTTPException(404, "poc file missing")
            return FileResponse(target, filename=target.name)
        scripts = _list_poc_scripts(base)
        if not scripts:
            raise HTTPException(404, "poc scripts missing")
        if len(scripts) == 1:
            return FileResponse(scripts[0], filename=scripts[0].name)
        data = _zip_files([(str(p.relative_to(base)), p) for p in scripts])
        return Response(
            content=data,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{slug}-poc.zip"'},
        )

    if kind == "exp":
        base = Path(row.artifact.exp_path) if row.artifact.exp_path else None
        if not base or not base.exists():
            raise HTTPException(404, "exp missing")
        if file:
            target = (base / file).resolve()
            if not str(target).startswith(str(base.resolve())) or not is_exp_file(target):
                raise HTTPException(404, "exp file missing")
            return FileResponse(target, filename=target.name)
        files = list_exp_files(base)
        if not files:
            raise HTTPException(404, "exp files missing")
        app = detect_app_slug(base, component=row.component, fallback=slug)
        # Enten 布局：{组件名}/xxx.go + xxx.yml
        data = _zip_files([(pack_relpath(p, base, app), p) for p in files])
        return Response(
            content=data,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{slug}-exp.zip"'},
        )

    # nuclei
    base = Path(row.artifact.nuclei_path) if row.artifact.nuclei_path else None
    if not base or not base.exists():
        raise HTTPException(404, "nuclei missing")
    if file:
        target = (base / file).resolve()
        if not str(target).startswith(str(base.resolve())) or not target.is_file():
            raise HTTPException(404, "nuclei file missing")
        return FileResponse(target, filename=target.name)
    templates = sorted(base.glob("*.y*ml"))
    if not templates:
        raise HTTPException(404, "nuclei templates missing")
    if len(templates) == 1:
        return FileResponse(templates[0], filename=templates[0].name)
    data = _zip_files([(p.name, p) for p in templates])
    return Response(
        content=data,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{slug}-nuclei.zip"'},
    )
