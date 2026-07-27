from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session, joinedload

from ..models import DockerEnv, Vulnerability, get_db
from ..schemas import DockerEnvOut
from ..services.docker_service import build_target_url, docker_service

router = APIRouter(prefix="/api/docker", tags=["docker"])


def _env_for_vuln(db: Session, vuln_id: int) -> DockerEnv:
    vuln = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.docker_env))
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not vuln or not vuln.docker_env:
        raise HTTPException(404, "docker env not found")
    return vuln.docker_env


def _sync_status(env: DockerEnv, db: Session) -> DockerEnv:
    if env.container_id:
        env.status = docker_service.container_status(env.container_id)
        if env.host_port and not env.target_url:
            env.target_url = build_target_url(env.host_port)
        db.commit()
        db.refresh(env)
    return env


@router.get("/containers")
def list_containers():
    if not docker_service.ping():
        raise HTTPException(503, "docker unavailable")
    return docker_service.list_autopoc_containers()


@router.get("/vulns/{vuln_id}", response_model=DockerEnvOut)
def get_vuln_docker(vuln_id: int, db: Session = Depends(get_db)):
    env = _env_for_vuln(db, vuln_id)
    return DockerEnvOut.model_validate(_sync_status(env, db))


@router.post("/vulns/{vuln_id}/start", response_model=DockerEnvOut)
def start_container(vuln_id: int, db: Session = Depends(get_db)):
    env = _env_for_vuln(db, vuln_id)
    if not env.container_id:
        raise HTTPException(400, "no container_id")
    try:
        env.status = docker_service.start(env.container_id)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(500, str(exc)) from exc
    db.commit()
    db.refresh(env)
    return DockerEnvOut.model_validate(env)


@router.post("/vulns/{vuln_id}/stop", response_model=DockerEnvOut)
def stop_container(vuln_id: int, db: Session = Depends(get_db)):
    env = _env_for_vuln(db, vuln_id)
    if not env.container_id:
        raise HTTPException(400, "no container_id")
    try:
        env.status = docker_service.stop(env.container_id)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(500, str(exc)) from exc
    db.commit()
    db.refresh(env)
    return DockerEnvOut.model_validate(env)
