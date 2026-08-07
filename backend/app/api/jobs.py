import asyncio
import json
import re
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import PlainTextResponse, StreamingResponse
from sqlalchemy.orm import Session, joinedload

from ..models import ComponentJob, SessionLocal, Vulnerability, get_db
from ..schemas import JobCreate, JobDocsOut, JobListOut, JobOut, RerunRequest
from ..services import paths
from ..services.aliases import parse_aliases
from ..services.live_log import live_log
from ..services.pipeline import pipeline_manager

router = APIRouter(prefix="/api/jobs", tags=["jobs"])

ACTIVE_STATUSES = frozenset(
    {"pending", "discovering", "processing", "queued", "docker_building", "poc_running"}
)

_MAX_CLOSED_DOCS = 20
_MAX_CLOSED_DOC_BYTES = 20 * 1024 * 1024
_SAFE_DOC_NAME = re.compile(r"[^\w.\-()\u4e00-\u9fff]+", re.UNICODE)


def _sanitize_doc_name(name: str | None, index: int) -> str:
    raw = Path(name or "").name.strip() or f"doc-{index}"
    cleaned = _SAFE_DOC_NAME.sub("_", raw).strip("._") or f"doc-{index}"
    return cleaned[:180]


def _list_job_docs(job_id: int) -> list[str]:
    docs = paths.docs_dir(job_id)
    return sorted(p.name for p in docs.iterdir() if p.is_file())


def _enrich_vuln_out(out: JobOut, job: ComponentJob) -> JobOut:
    out.discover_session = pipeline_manager.find_discover_session(
        job_id=job.id,
        phase_runs=list(job.phase_runs or []),
    )
    out.docs = _list_job_docs(job.id) if job.mode == "closed_source" else []
    by_id = {r.id: r for r in job.vulnerabilities}
    for v in out.vulnerabilities:
        row = by_id.get(v.id)
        phase_runs = list(row.phase_runs or []) if row else None
        v.aliases = parse_aliases(row.aliases) if row else []
        v.job_mode = job.mode
        v.docker_session = pipeline_manager.find_docker_session(
            job_id=v.job_id,
            vuln_id=v.id,
            phase_runs=phase_runs,
        )
        v.poc_session = pipeline_manager.find_poc_session(
            job_id=v.job_id,
            vuln_id=v.id,
            phase_runs=phase_runs,
        )
    return out


@router.get("", response_model=list[JobListOut])
def list_jobs(db: Session = Depends(get_db)):
    jobs = (
        db.query(ComponentJob)
        .filter(ComponentJob.mode != "benchmark")
        .order_by(ComponentJob.id.desc())
        .all()
    )
    return [
        JobListOut(
            id=j.id,
            component=j.component,
            mode=j.mode or "natural_language",
            input_text=j.input_text,
            target_url=j.target_url,
            status=j.status,
            error=j.error,
            created_at=j.created_at,
            updated_at=j.updated_at,
            vuln_count=len(j.vulnerabilities),
        )
        for j in jobs
    ]


@router.post("", response_model=JobOut)
def create_job(body: JobCreate, db: Session = Depends(get_db)):
    text = body.input.strip()
    job = ComponentJob(
        component=text[:256],
        mode="natural_language",
        input_text=text,
        status="pending",
    )
    db.add(job)
    db.commit()
    db.refresh(job)
    live_log.append(
        job.id,
        "任务已创建，模式: natural_language（仅 discover；全局自动模式在漏洞目录启动）",
        source="system",
    )
    pipeline_manager.start_job(job.id)
    return _job_detail(db, job.id)


@router.post("/closed-source", response_model=JobOut)
async def create_closed_source_job(
    target_url: str = Form(..., min_length=1, max_length=1024),
    input: str = Form(""),
    component: str = Form(""),
    files: list[UploadFile] = File(default=[]),
    db: Session = Depends(get_db),
):
    """闭源漏洞添加：上传文档 + 靶场 URL + 可选提示词，随后判别并自动 poc。"""
    url = target_url.strip()
    if not url:
        raise HTTPException(400, "target_url required")
    hint = (input or "").strip()
    label = (component or "").strip() or hint[:80] or url[:80]
    uploads = [f for f in (files or []) if f is not None and (f.filename or "").strip()]
    if len(uploads) > _MAX_CLOSED_DOCS:
        raise HTTPException(400, f"最多上传 {_MAX_CLOSED_DOCS} 个文档")
    if not uploads and not hint:
        raise HTTPException(400, "请至少上传一份文档或填写提示词")

    job = ComponentJob(
        component=label[:256],
        mode="closed_source",
        input_text=hint or None,
        target_url=url[:1024],
        status="pending",
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    docs = paths.docs_dir(job.id)
    saved = 0
    used_names: set[str] = set()
    for i, upload in enumerate(uploads, start=1):
        name = _sanitize_doc_name(upload.filename, i)
        if name in used_names:
            stem = Path(name).stem
            suffix = Path(name).suffix
            name = f"{stem}-{i}{suffix}"
        used_names.add(name)
        dest = docs / name
        data = await upload.read(_MAX_CLOSED_DOC_BYTES + 1)
        if len(data) > _MAX_CLOSED_DOC_BYTES:
            job.status = "failed"
            job.error = f"文档过大：{name}（上限 {_MAX_CLOSED_DOC_BYTES // (1024 * 1024)}MB）"
            db.commit()
            raise HTTPException(400, job.error)
        dest.write_bytes(data)
        saved += 1

    live_log.append(
        job.id,
        f"闭源任务已创建：靶场 {url}，文档 {saved} 份"
        + ("，含用户提示词" if hint else ""),
        source="system",
    )
    pipeline_manager.start_job(job.id)
    return _job_detail(db, job.id)


@router.get("/{job_id}", response_model=JobOut)
def get_job(job_id: int, db: Session = Depends(get_db)):
    return _job_detail(db, job_id)


@router.get("/{job_id}/docs", response_model=JobDocsOut)
def get_job_docs(job_id: int, db: Session = Depends(get_db)):
    job = db.get(ComponentJob, job_id)
    if not job:
        raise HTTPException(404, "job not found")
    return JobDocsOut(files=_list_job_docs(job_id))


@router.get("/{job_id}/log")
def get_job_log(job_id: int, offset: int = 0, db: Session = Depends(get_db)):
    if not db.get(ComponentJob, job_id):
        raise HTTPException(404, "job not found")
    text, new_offset = live_log.read_from(job_id, offset)
    return {"offset": new_offset, "text": text}


@router.get("/{job_id}/events")
def get_job_events(job_id: int, offset: int = 0, db: Session = Depends(get_db)):
    if not db.get(ComponentJob, job_id):
        raise HTTPException(404, "job not found")
    events, new_offset = live_log.read_events_from(job_id, offset)
    return {"offset": new_offset, "events": events}


@router.get("/{job_id}/log/tail", response_class=PlainTextResponse)
def get_job_log_tail(job_id: int, db: Session = Depends(get_db)):
    if not db.get(ComponentJob, job_id):
        raise HTTPException(404, "job not found")
    return live_log.tail(job_id)


@router.get("/{job_id}/stream")
async def stream_job(job_id: int, request: Request, db: Session = Depends(get_db)):
    if not db.get(ComponentJob, job_id):
        raise HTTPException(404, "job not found")

    async def event_generator():
        offset = 0
        last_status: str | None = None
        while True:
            if await request.is_disconnected():
                break
            events, offset = live_log.read_events_from(job_id, offset)
            for ev in events:
                payload = json.dumps({"type": "event", **ev}, ensure_ascii=False)
                yield f"data: {payload}\n\n"

            with SessionLocal() as session:
                job = session.get(ComponentJob, job_id)
                if not job:
                    break
                status = job.status
                error = job.error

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


@router.post("/{job_id}/rerun", response_model=JobOut)
def rerun_job(job_id: int, body: RerunRequest, db: Session = Depends(get_db)):
    job = db.get(ComponentJob, job_id)
    if not job:
        raise HTTPException(404, "job not found")
    if body.phase != "discover":
        raise HTTPException(400, "job-level rerun only supports phase=discover")
    if pipeline_manager.is_auto_running():
        raise HTTPException(409, "全局自动模式运行中，请稍后再重跑 discover")
    job.status = "pending"
    job.error = None
    db.commit()
    instruction = (body.instruction or "").strip() or None
    if body.resume is True:
        msg = "接续 discover 阶段"
        if instruction:
            msg += f"（用户指令：{instruction[:200]}）"
        live_log.append(job_id, msg, source="system")
    elif body.resume is False:
        live_log.append(job_id, "全新重跑 discover 阶段", source="system")
    else:
        live_log.append(job_id, "重新运行 discover 阶段", source="system")
    pipeline_manager.rerun_job_discover(
        job_id, resume=body.resume, instruction=instruction
    )
    return _job_detail(db, job_id)


def _job_detail(db: Session, job_id: int) -> JobOut:
    job = (
        db.query(ComponentJob)
        .options(
            joinedload(ComponentJob.vulnerabilities).joinedload(Vulnerability.docker_env),
            joinedload(ComponentJob.vulnerabilities).joinedload(Vulnerability.artifact),
            joinedload(ComponentJob.vulnerabilities).joinedload(Vulnerability.phase_runs),
            joinedload(ComponentJob.phase_runs),
        )
        .filter(ComponentJob.id == job_id)
        .first()
    )
    if not job:
        raise HTTPException(404, "job not found")
    out = JobOut.model_validate(job)
    return _enrich_vuln_out(out, job)
