from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session, joinedload

from ..models import DockerEnv, Vulnerability, get_db
from ..schemas import (
    DockerContainerOut,
    DockerEnvOut,
    DockerImagePruneRequest,
    DockerImagePruneResult,
    DockerImageUsageOut,
    DockerStopBatchOut,
    DockerStopItemOut,
    DockerStopRequest,
)
from ..services import paths
from ..services.docker_service import build_target_url, docker_service
from ..services.image_cleaner import normalize_mode, run_cleanup
from ..services.lab_ports import any_host_ports_in_use
from ..services.lab_recreate import (
    LabRecreateError,
    find_lab_compose_file,
    find_lab_dockerfile,
    recreate_and_start,
)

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


@router.get("/images/usage", response_model=DockerImageUsageOut)
def images_usage():
    if not docker_service.ping():
        raise HTTPException(503, "docker unavailable")
    try:
        return DockerImageUsageOut.model_validate(docker_service.image_disk_usage())
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(503, f"docker error: {exc}") from exc


@router.post("/images/prune", response_model=DockerImagePruneResult)
def prune_images(body: DockerImagePruneRequest | None = None):
    """手动清理 Docker 镜像 / 构建缓存 / Volume。

    默认只清悬空镜像；``unused`` 可清全部未引用镜像。
    ``remove_stopped=true`` 时先删已停止的 autopoc 容器，便于回收对应镜像。
    ``prune_volumes=true`` 时清理未被容器引用的本地 Volume。
    """
    body = body or DockerImagePruneRequest()
    raw = (body.mode or "unused").strip().lower()
    if raw not in ("dangling", "unused", "off", ""):
        raise HTTPException(400, "mode 须为 dangling 或 unused")
    mode = normalize_mode(raw)
    if mode == "off":
        # 手动接口不允许传 off：视为 unused
        mode = "unused"
    from ..services.image_cleaner import clamp_max_gb

    max_gb = clamp_max_gb(body.max_gb)
    result = run_cleanup(
        mode=mode,
        prune_build_cache=bool(body.prune_build_cache),
        remove_stopped=bool(body.remove_stopped),
        prune_volumes=bool(body.prune_volumes),
        max_gb=max_gb,
    )
    return DockerImagePruneResult.model_validate(result)


@router.get("/vulns/{vuln_id}", response_model=DockerEnvOut)
def get_vuln_docker(vuln_id: int, db: Session = Depends(get_db)):
    env = _env_for_vuln(db, vuln_id)
    return DockerEnvOut.model_validate(_sync_status(env, db))


def _apply_port_fields(env: DockerEnv, result: dict) -> None:
    """把 recreate 结果中的宿主机端口 / target_url 回写到 DB。"""
    for field in (
        "host_port",
        "jdwp_host_port",
        "inspect_host_port",
        "debugpy_host_port",
        "xdebug_client_port",
    ):
        if field in result and result[field] is not None:
            setattr(env, field, result[field])
    if result.get("target_url"):
        env.target_url = result["target_url"]
    elif env.host_port and not env.target_url:
        env.target_url = build_target_url(env.host_port)


@router.post("/vulns/{vuln_id}/start", response_model=DockerEnvOut)
def start_container(vuln_id: int, db: Session = Depends(get_db)):
    vuln = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.docker_env))
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not vuln or not vuln.docker_env:
        raise HTTPException(404, "docker env not found")
    env = vuln.docker_env

    if not env.container_id and not env.container_name and not env.image:
        work = paths.docker_dir(vuln.job_id, vuln.id)
        env_file = work / "env.json"
        has_lab = (env_file.is_file() and env_file.stat().st_size > 0) or (
            find_lab_dockerfile(work) is not None or find_lab_compose_file(work) is not None
        )
        if not has_lab:
            raise HTTPException(400, "no container_id")

    if not docker_service.ping():
        raise HTTPException(503, "docker unavailable")

    current_status = (
        docker_service.container_status(env.container_id) if env.container_id else "absent"
    )

    def _apply_recreate_result(result: dict) -> DockerEnvOut:
        env.container_id = result.get("container_id") or env.container_id
        if result.get("container_name"):
            env.container_name = result["container_name"]
        if result.get("image"):
            env.image = result["image"]
        _apply_port_fields(env, result)
        env.status = result.get("status") or docker_service.container_status(env.container_id)
        db.commit()
        db.refresh(env)
        return DockerEnvOut.model_validate(env)

    def _do_recreate(*, force: bool = False) -> DockerEnvOut:
        try:
            result = recreate_and_start(
                job_id=vuln.job_id,
                vuln_id=vuln.id,
                identifier=vuln.identifier,
                image=env.image,
                container_name=env.container_name,
                host_port=env.host_port,
                container_port=env.container_port,
                jdwp_host_port=env.jdwp_host_port,
                jdwp_container_port=env.jdwp_container_port,
                inspect_host_port=env.inspect_host_port,
                inspect_container_port=env.inspect_container_port,
                debugpy_host_port=env.debugpy_host_port,
                debugpy_container_port=env.debugpy_container_port,
                memory_limit=env.memory_limit,
                cpu_limit=env.cpu_limit,
                force_recreate=force,
            )
        except LabRecreateError as exc:
            raise HTTPException(500, str(exc)) from exc
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(500, f"重建靶场失败：{exc}") from exc
        return _apply_recreate_result(result)

    ports_busy = any_host_ports_in_use(
        host_port=env.host_port,
        jdwp_host_port=env.jdwp_host_port,
        inspect_host_port=env.inspect_host_port,
        debugpy_host_port=env.debugpy_host_port,
    )

    # 容器还在：端口空闲则尝试 start；端口冲突或启动失败则换端口重建
    if current_status != "absent":
        if current_status != "running" and ports_busy:
            return _do_recreate(force=True)
        try:
            env.status = docker_service.start(env.container_id)  # type: ignore[arg-type]
        except Exception as exc:  # noqa: BLE001
            # start 失败也尝试重建；重建仍失败则带上原始错误
            try:
                return _do_recreate(force=True)
            except HTTPException as recreate_exc:
                raise HTTPException(
                    500,
                    f"启动失败：{exc}；重建亦失败：{recreate_exc.detail}",
                ) from recreate_exc
        if env.status == "running":
            db.commit()
            db.refresh(env)
            return DockerEnvOut.model_validate(env)
        # 启动即崩：删除坏容器并按 docker/ 产物重建
        return _do_recreate(force=True)

    # 容器已不存在（常见于镜像清理删掉已停容器）
    return _do_recreate(force=False)


class DockerEnvPatch(BaseModel):
    host_port: int | None = None
    jdwp_host_port: int | None = None
    inspect_host_port: int | None = None
    debugpy_host_port: int | None = None
    xdebug_client_port: int | None = None


@router.patch("/vulns/{vuln_id}", response_model=DockerEnvOut)
def patch_docker_env(vuln_id: int, body: DockerEnvPatch, db: Session = Depends(get_db)):
    """手动修改靶场端口配置。"""
    env = _env_for_vuln(db, vuln_id)
    if body.host_port is not None:
        env.host_port = body.host_port
        env.target_url = build_target_url(body.host_port)
    if body.jdwp_host_port is not None:
        env.jdwp_host_port = body.jdwp_host_port
    if body.inspect_host_port is not None:
        env.inspect_host_port = body.inspect_host_port
    if body.debugpy_host_port is not None:
        env.debugpy_host_port = body.debugpy_host_port
    if body.xdebug_client_port is not None:
        env.xdebug_client_port = body.xdebug_client_port
    db.commit()
    db.refresh(env)
    return DockerEnvOut.model_validate(env)


@router.post("/vulns/{vuln_id}/stop", response_model=DockerEnvOut)
def stop_container(vuln_id: int, db: Session = Depends(get_db)):
    """停止该漏洞全部相关容器（主服务 + MySQL/Postgres 等附属）。"""
    vuln = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.docker_env))
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not vuln or not vuln.docker_env:
        raise HTTPException(404, "docker env not found")
    env = vuln.docker_env
    if not env.container_id and not vuln.identifier:
        raise HTTPException(400, "no container_id")
    try:
        results = docker_service.stop_for_vuln(
            identifier=vuln.identifier,
            primary_container_id=env.container_id,
        )
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(500, str(exc)) from exc
    if env.container_id:
        env.status = docker_service.container_status(env.container_id)
    elif results:
        env.status = results[0].get("status") or "absent"
    else:
        env.status = "absent"
    db.commit()
    db.refresh(env)
    return DockerEnvOut.model_validate(env)
