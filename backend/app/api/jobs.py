import asyncio
import json

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse, StreamingResponse
from sqlalchemy.orm import Session, joinedload

from ..models import ComponentJob, SessionLocal, Vulnerability, get_db
from ..schemas import JobCreate, JobListOut, JobOut, RerunRequest
from ..services.live_log import live_log
from ..services.pipeline import pipeline_manager

router = APIRouter(prefix="/api/jobs", tags=["jobs"])

ACTIVE_STATUSES = frozenset(
    {"pending", "discovering", "processing", "queued", "docker_building", "poc_running"}
)


@router.get("", response_model=list[JobListOut])
def list_jobs(db: Session = Depends(get_db)):
    jobs = db.query(ComponentJob).order_by(ComponentJob.id.desc()).all()
    return [
        JobListOut(
            id=j.id,
            component=j.component,
            mode=j.mode or "natural_language",
            input_text=j.input_text,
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
        mode=body.mode,
        input_text=text,
        status="pending",
    )
    db.add(job)
    db.commit()
    db.refresh(job)
    live_log.append(
        job.id,
        f"任务已创建，模式: {body.mode}（仅 discover；全局自动模式在漏洞目录启动）",
        source="system",
    )
    pipeline_manager.start_job(job.id)
    return _job_detail(db, job.id)


@router.get("/{job_id}", response_model=JobOut)
def get_job(job_id: int, db: Session = Depends(get_db)):
    return _job_detail(db, job_id)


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
async def stream_job(job_id: int, db: Session = Depends(get_db)):
    if not db.get(ComponentJob, job_id):
        raise HTTPException(404, "job not found")

    async def event_generator():
        offset = 0
        last_status: str | None = None
        idle_after_done = 0
        while idle_after_done < 6:
            events, offset = live_log.read_events_from(job_id, offset)
            for ev in events:
                payload = json.dumps({"type": "event", **ev}, ensure_ascii=False)
                yield f"data: {payload}\n\n"
                idle_after_done = 0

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

            if status in ("completed", "completed_with_errors", "failed"):
                idle_after_done += 1
            else:
                idle_after_done = 0

            await asyncio.sleep(0.35)

        yield f"data: {json.dumps({'type': 'end'})}\n\n"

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
    out.discover_session = pipeline_manager.find_discover_session(
        job_id=job.id,
        phase_runs=list(job.phase_runs or []),
    )
    by_id = {r.id: r for r in job.vulnerabilities}
    for v in out.vulnerabilities:
        row = by_id.get(v.id)
        phase_runs = list(row.phase_runs or []) if row else None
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
