from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session, joinedload

from ..models import DockerEnv, Vulnerability, get_db
from ..schemas import (
    DockerContainerOut,
    DockerEnvOut,
    DockerStopBatchOut,
    DockerStopItemOut,
    DockerStopRequest,
)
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


def _sync_env_statuses(db: Session, container_ids: list[str]) -> None:
    """按 container_id 回写 DockerEnv.status。"""
    if not container_ids:
        return
    envs = (
        db.query(DockerEnv)
        .filter(DockerEnv.container_id.in_(container_ids))
        .all()
    )
    # 也可能用 short id / 前缀匹配
    if not envs:
        all_envs = (
            db.query(DockerEnv)
            .filter(DockerEnv.container_id.isnot(None))
            .all()
        )
        id_set = set(container_ids)
        envs = [
            e
            for e in all_envs
            if e.container_id
            and (
                e.container_id in id_set
                or any(cid.startswith(e.container_id) or e.container_id.startswith(cid) for cid in id_set)
            )
        ]
    for env in envs:
        if env.container_id:
            env.status = docker_service.container_status(env.container_id)
    if envs:
        db.commit()


def _vuln_id_by_container(db: Session) -> dict[str, int]:
    rows = (
        db.query(DockerEnv.container_id, DockerEnv.vulnerability_id)
        .filter(DockerEnv.container_id.isnot(None))
        .all()
    )
    mapping: dict[str, int] = {}
    for cid, vid in rows:
        if cid:
            mapping[cid] = vid
            mapping[cid[:12]] = vid
    return mapping


@router.get("/containers", response_model=list[DockerContainerOut])
def list_containers(
    running_only: bool = Query(False, description="仅返回运行中的容器"),
    db: Session = Depends(get_db),
):
    if not docker_service.ping():
        raise HTTPException(503, "docker unavailable")
    try:
        items = docker_service.list_autopoc_containers(running_only=running_only)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(503, f"docker error: {exc}") from exc
    vuln_map = _vuln_id_by_container(db)
    out: list[DockerContainerOut] = []
    for item in items:
        vid = vuln_map.get(item["id"]) or vuln_map.get(item["short_id"])
        out.append(
            DockerContainerOut(
                id=item["id"],
                short_id=item["short_id"],
                name=item["name"],
                status=item["status"],
                image=item["image"],
                ports=item.get("ports") or [],
                labels=item.get("labels") or {},
                vuln_identifier=item.get("vuln_identifier"),
                vulnerability_id=vid,
                created=item.get("created"),
            )
        )
    return out


@router.post("/containers/stop", response_model=DockerStopBatchOut)
def stop_containers_batch(body: DockerStopRequest, db: Session = Depends(get_db)):
    """批量停止本项目容器（仅 label autopoc=1）。须注册在 {container_id} 路由之前。"""
    if not docker_service.ping():
        raise HTTPException(503, "docker unavailable")
    results = docker_service.stop_many(body.ids)
    _sync_env_statuses(db, [r["id"] for r in results if not r.get("error")])
    return DockerStopBatchOut(
        results=[DockerStopItemOut.model_validate(r) for r in results]
    )


@router.post("/containers/{container_id}/stop", response_model=DockerStopItemOut)
def stop_container_by_id(container_id: str, db: Session = Depends(get_db)):
    if not docker_service.ping():
        raise HTTPException(503, "docker unavailable")
    if not docker_service.is_autopoc_container(container_id):
        raise HTTPException(404, "autopoc container not found")
    try:
        status = docker_service.stop(container_id)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(500, str(exc)) from exc
    _sync_env_statuses(db, [container_id])
    return DockerStopItemOut(id=container_id, status=status)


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
