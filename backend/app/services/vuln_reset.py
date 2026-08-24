"""将漏洞恢复为 discover 后的初始态，便于完整重跑 docker + poc。

清除本漏洞磁盘产物与阶段记录，不触碰组件 Memory（data/memory/）。
闭源保留 external 靶场地址。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session, joinedload

from ..models import Artifact, DockerEnv, PhaseRun, Vulnerability, utcnow
from . import paths
from .live_log import live_log

# 流水线进行中：禁止重置，避免与运行中的 Codex / 容器打架
_ACTIVE_STATUSES = frozenset(
    {
        "queued",
        "docker_building",
        "poc_running",
        "pending_review",
    }
)


@dataclass
class VulnResetResult:
    vulnerability_id: int
    identifier: str
    closed_source: bool
    disk_cleared: bool
    containers_removed: list[dict[str, Any]] = field(default_factory=list)
    phase_runs_deleted: int = 0


class VulnResetError(Exception):
    def __init__(self, message: str, *, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def _has_running_phase(db: Session, vuln_id: int) -> str | None:
    row = (
        db.query(PhaseRun.phase)
        .filter(
            PhaseRun.vulnerability_id == vuln_id,
            PhaseRun.status == "running",
        )
        .first()
    )
    return row[0] if row else None


def reset_vuln_to_initial(db: Session, vuln_id: int) -> VulnResetResult:
    """恢复漏洞为初始状态（status=discovered），可随后重新构建 + 复现。"""
    from .docker_service import docker_service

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
        raise VulnResetError("vulnerability not found", status_code=404)

    if row.status in _ACTIVE_STATUSES:
        raise VulnResetError(
            f"漏洞正在进行中（status={row.status}），请先停止自动模式或等待阶段结束后再重置",
            status_code=409,
        )
    active_phase = _has_running_phase(db, vuln_id)
    if active_phase:
        raise VulnResetError(
            f"仍有 running 阶段 {active_phase}，请等待结束后再重置",
            status_code=409,
        )

    is_closed = bool(row.job and row.job.mode == "closed_source")
    ident = row.identifier
    job_id = row.job_id
    env = row.docker_env
    containers_removed: list[dict[str, Any]] = []
    container_cleanup_error: str | None = None

    if not is_closed:
        primary_cid = env.container_id if env else None
        try:
            if docker_service.ping():
                containers_removed = docker_service.remove_for_vuln(
                    identifier=ident,
                    primary_container_id=primary_cid,
                )
                if not containers_removed and primary_cid:
                    try:
                        if docker_service.is_autopoc_container(primary_cid):
                            docker_service.remove(primary_cid, force=True)
                            containers_removed = [
                                {
                                    "id": primary_cid,
                                    "name": None,
                                    "status": "removed",
                                    "error": None,
                                }
                            ]
                    except Exception:  # noqa: BLE001
                        pass
        except Exception as exc:  # noqa: BLE001
            container_cleanup_error = str(exc)

    disk_cleared = paths.clear_vuln_workdir(job_id, vuln_id)

    if container_cleanup_error:
        live_log.append_vuln(
            job_id,
            vuln_id,
            f"重置时清理容器失败（已继续清盘）: {container_cleanup_error}",
            source="system",
        )

    if row.artifact is not None:
        db.delete(row.artifact)
        row.artifact = None
    else:
        db.query(Artifact).filter(Artifact.vulnerability_id == vuln_id).delete(
            synchronize_session=False
        )

    if is_closed:
        target = None
        if env and env.target_url:
            target = env.target_url
        elif row.job and row.job.target_url:
            target = row.job.target_url
        if env is None:
            env = DockerEnv(
                vulnerability_id=vuln_id,
                status="external",
                target_url=target,
            )
            db.add(env)
            row.docker_env = env
        else:
            env.image = None
            env.container_id = None
            env.container_name = None
            env.status = "external"
            env.host_port = None
            env.container_port = None
            env.jdwp_host_port = None
            env.jdwp_container_port = None
            env.inspect_host_port = None
            env.inspect_container_port = None
            env.debugpy_host_port = None
            env.debugpy_container_port = None
            env.xdebug_client_port = None
            env.runtime = None
            env.target_url = target
            env.memory_limit = None
            env.cpu_limit = None
            env.compose_or_run_notes = None
            env.updated_at = utcnow()
    else:
        if env is not None:
            db.delete(env)
            row.docker_env = None
        else:
            db.query(DockerEnv).filter(DockerEnv.vulnerability_id == vuln_id).delete(
                synchronize_session=False
            )

    deleted_runs = (
        db.query(PhaseRun)
        .filter(PhaseRun.vulnerability_id == vuln_id)
        .delete(synchronize_session=False)
    )

    row.status = "discovered"
    row.error = None
    row.review_rounds = 0
    row.review_forced_pass = False
    row.updated_at = utcnow()

    db.commit()
    db.expire(row)

    live_log.append_vuln(
        job_id,
        vuln_id,
        "用户将漏洞恢复为初始状态（已清产物/阶段记录；组件 Memory 保留）",
        source="system",
    )
    live_log.append(
        job_id,
        f"漏洞 {ident} (id={vuln_id}) 已重置为 discovered",
        source="system",
    )

    return VulnResetResult(
        vulnerability_id=vuln_id,
        identifier=ident,
        closed_source=is_closed,
        disk_cleared=disk_cleared,
        containers_removed=containers_removed,
        phase_runs_deleted=int(deleted_runs or 0),
    )
