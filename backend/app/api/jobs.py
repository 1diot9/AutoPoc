from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session, joinedload

from ..models import ComponentJob, Vulnerability, get_db
from ..schemas import JobCreate, JobListOut, JobOut, RerunRequest
from ..services.pipeline import pipeline_manager

router = APIRouter(prefix="/api/jobs", tags=["jobs"])


@router.get("", response_model=list[JobListOut])
def list_jobs(db: Session = Depends(get_db)):
    jobs = db.query(ComponentJob).order_by(ComponentJob.id.desc()).all()
    return [
        JobListOut(
            id=j.id,
            component=j.component,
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
    job = ComponentJob(component=body.component.strip(), status="pending")
    db.add(job)
    db.commit()
    db.refresh(job)
    pipeline_manager.start_job(job.id)
    return _job_detail(db, job.id)


@router.get("/{job_id}", response_model=JobOut)
def get_job(job_id: int, db: Session = Depends(get_db)):
    return _job_detail(db, job_id)


@router.post("/{job_id}/rerun", response_model=JobOut)
def rerun_job(job_id: int, body: RerunRequest, db: Session = Depends(get_db)):
    job = db.get(ComponentJob, job_id)
    if not job:
        raise HTTPException(404, "job not found")
    if body.phase != "discover":
        raise HTTPException(400, "job-level rerun only supports phase=discover")
    job.status = "pending"
    job.error = None
    db.commit()
    pipeline_manager.rerun_job_discover(job_id)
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
    return JobOut.model_validate(job)
