from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .api import (
    auto,
    benchmark,
    custom_artifacts,
    docker_api,
    exploit,
    jobs,
    kb,
    migration,
    shell,
    system,
    tools,
    vulns,
)
from .models import ComponentJob, PhaseRun, SessionLocal, Vulnerability, init_db
from .services.live_log import live_log

app = FastAPI(title="AutoPoc", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(jobs.router)
app.include_router(vulns.router)
app.include_router(docker_api.router)
app.include_router(system.router)
app.include_router(shell.router)
app.include_router(auto.router)
app.include_router(benchmark.router)
app.include_router(exploit.router)
app.include_router(migration.router)
app.include_router(kb.router)
app.include_router(custom_artifacts.router)
app.include_router(tools.router)


@app.on_event("startup")
def on_startup() -> None:
    init_db()
    _reset_stale_states()
    _sync_kb_mcp_config()
    _sync_backup_scheduler()
    _import_seed_kb_if_empty()
    _sync_repo_kb()
    from .services.log_cleaner import start_background_cleaner
    from .services.image_cleaner import start_background_cleaner as start_image_cleaner

    start_background_cleaner()
    start_image_cleaner()


@app.on_event("shutdown")
def on_shutdown() -> None:
    from .api.migration import backup_scheduler
    from .services.kb_mcp_manager import kb_mcp_manager
    from .services.log_cleaner import stop_background_cleaner
    from .services.image_cleaner import stop_background_cleaner as stop_image_cleaner

    try:
        kb_mcp_manager.stop()
    except Exception:  # noqa: BLE001
        pass
    try:
        from .services.wire_gateway.manager import wire_gateway_manager

        wire_gateway_manager.stop()
    except Exception:  # noqa: BLE001
        pass
    try:
        backup_scheduler.stop()
    except Exception:  # noqa: BLE001
        pass
    stop_background_cleaner()
    stop_image_cleaner()


def _sync_backup_scheduler() -> None:
    """把 DB 中的定时备份配置同步到调度器。"""
    from .api.migration import backup_scheduler
    from .models import AppSettings

    with SessionLocal() as db:
        row = db.query(AppSettings).first()
        if not row:
            return
        backup_scheduler.configure(
            enabled=bool(getattr(row, "backup_enabled", False)),
            interval_hours=int(getattr(row, "backup_interval_hours", 24)),
            keep=int(getattr(row, "backup_keep", 7)),
            backup_dir=str(getattr(row, "backup_dir", "") or ""),
        )


def _sync_kb_mcp_config() -> None:
    """把 DB 中的 MCP 绑定配置同步到管理器。"""
    from .models import AppSettings
    from .services.kb_mcp_manager import kb_mcp_manager

    with SessionLocal() as db:
        row = db.query(AppSettings).first()
        if not row:
            return
        try:
            kb_mcp_manager.configure(
                host=getattr(row, "kb_mcp_host", None) or "127.0.0.1",
                port=int(getattr(row, "kb_mcp_port", None) or 8765),
                token=getattr(row, "kb_mcp_token", None) or "",
            )
        except ValueError:
            pass


# 进程间状态中断的 Job/Vuln 状态集合
_RUNNING_JOB_STATUSES = {"discovering", "processing", "pending"}
_RUNNING_VULN_STATUSES = {
    "queued",
    "docker_building",
    "poc_running",
    "pending_review",
}


def _reset_stale_states() -> None:
    """将上次进程中断时遗留的「运行中」状态重置为 failed，并尽量保留可接续的 Codex session。"""
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        stale_jobs = (
            db.query(ComponentJob)
            .filter(ComponentJob.status.in_(_RUNNING_JOB_STATUSES))
            .all()
        )
        for job in stale_jobs:
            job.status = "failed"
            job.error = "进程重启，任务中断（请手动重跑）"

            running_discover = (
                db.query(PhaseRun)
                .filter(
                    PhaseRun.job_id == job.id,
                    PhaseRun.phase == "discover",
                    PhaseRun.status == "running",
                )
                .all()
            )
            salvage = live_log.find_latest_thread_id(job.id, phase_prefix="discover")
            for run in running_discover:
                if salvage and not run.codex_session:
                    run.codex_session = salvage
                run.status = "interrupted"
                run.error = run.error or "进程重启，阶段中断"
                run.finished_at = now

        stale_vulns = (
            db.query(Vulnerability)
            .filter(Vulnerability.status.in_(_RUNNING_VULN_STATUSES))
            .all()
        )
        for vuln in stale_vulns:
            vuln.status = "failed"
            vuln.error = "进程重启，阶段中断（请手动重跑）"

            # 关闭仍在 running 的 phase_runs，并从 live.events 捞 session 以便后续接续
            running_runs = (
                db.query(PhaseRun)
                .filter(
                    PhaseRun.vulnerability_id == vuln.id,
                    PhaseRun.status == "running",
                )
                .all()
            )
            salvage = live_log.find_latest_thread_id(
                vuln.job_id, vuln.id, phase_prefix="poc:"
            )
            salvage_docker = live_log.find_latest_thread_id(
                vuln.job_id, vuln.id, phase_prefix="docker:"
            )
            for run in running_runs:
                if run.phase == "poc" and salvage and not run.codex_session:
                    run.codex_session = salvage
                if run.phase == "docker" and salvage_docker and not run.codex_session:
                    run.codex_session = salvage_docker
                run.status = "interrupted"
                run.error = run.error or "进程重启，阶段中断"
                run.finished_at = now

        if stale_jobs or stale_vulns:
            db.commit()


def _import_seed_kb_if_empty() -> None:
    """首次启动（库内无漏洞）时，自动导入仓库根目录 autopoc-kb-completed.zip。"""
    import logging

    from .services import kb_pack

    log = logging.getLogger("autopoc.kb")
    try:
        with SessionLocal() as db:
            stats = kb_pack.import_seed_kb_zip_if_empty(db)
        if stats is None:
            return
        log.info(
            "kb seed zip: imported=%s skipped=%s failed=%s",
            stats.imported,
            stats.skipped,
            stats.failed,
        )
        for w in stats.warnings[:20]:
            log.warning("kb seed zip: %s", w)
        for e in stats.errors[:20]:
            log.error("kb seed zip: %s", e)
    except Exception:  # noqa: BLE001
        log.exception("kb seed zip import failed")


def _sync_repo_kb() -> None:
    """启动时从仓库 kb/ 补缺导入已贡献的漏洞（不覆盖本地同 identifier）。"""
    import logging

    from .services import kb_pack

    log = logging.getLogger("autopoc.kb")
    kb = kb_pack.repo_kb_dir()
    if not kb.is_dir():
        return
    # 仅当存在带 meta.json 的条目时才导入
    if not any((p / "meta.json").is_file() for p in kb.iterdir() if p.is_dir()):
        return
    try:
        with SessionLocal() as db:
            stats = kb_pack.sync_repo_kb(db, replace=False)
        log.info(
            "kb sync: imported=%s skipped=%s failed=%s",
            stats.imported,
            stats.skipped,
            stats.failed,
        )
        for w in stats.warnings[:20]:
            log.warning("kb sync: %s", w)
        for e in stats.errors[:20]:
            log.error("kb sync: %s", e)
    except Exception:  # noqa: BLE001
        log.exception("kb sync failed")


@app.get("/api/health")
def health():
    return {"ok": True, "version": "0.1.0"}
