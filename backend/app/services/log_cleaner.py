"""日志定期清理服务。

清理范围：
  - data/jobs/{id}/live.log
  - data/jobs/{id}/live.events.jsonl
  - data/jobs/{id}/vulns/{vid}/live.log
  - data/jobs/{id}/vulns/{vid}/live.events.jsonl
  - data/auto/live.log
  - data/auto/live.events.jsonl

清理规则：文件最后修改时间超过 retention_days 天且对应任务/漏洞已处于终态
（completed / failed / interrupted），则删除该日志文件。
"""
from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

logger = logging.getLogger(__name__)

_LOG_FILENAMES = {"live.log", "live.events.jsonl"}
_TERMINAL_JOB_STATUSES = {"completed", "failed", "interrupted", "stopped"}
_TERMINAL_VULN_STATUSES = {"completed", "failed", "interrupted"}


def _cutoff(retention_days: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(days=retention_days)


def run_cleanup(retention_days: int) -> dict:
    """执行一次日志清理，返回统计摘要。

    retention_days <= 0 时清理所有终态任务的日志（不限时间）。
    """
    from ..config import DATA_DIR
    from ..models import ComponentJob, SessionLocal, Vulnerability

    cutoff = _cutoff(retention_days) if retention_days > 0 else None
    deleted_files: list[str] = []
    freed_bytes = 0

    with SessionLocal() as db:
        # ── 1. 任务级日志 ──────────────────────────────────────────────────
        stale_jobs = (
            db.query(ComponentJob)
            .filter(ComponentJob.status.in_(_TERMINAL_JOB_STATUSES))
            .all()
        )
        for job in stale_jobs:
            job_dir = DATA_DIR / "jobs" / str(job.id)
            for fname in _LOG_FILENAMES:
                p = job_dir / fname
                if p.exists() and (cutoff is None or _mtime_utc(p) < cutoff):
                    size = p.stat().st_size
                    p.unlink()
                    deleted_files.append(str(p))
                    freed_bytes += size

        # ── 2. 漏洞级日志 ─────────────────────────────────────────────────
        stale_vulns = (
            db.query(Vulnerability)
            .filter(Vulnerability.status.in_(_TERMINAL_VULN_STATUSES))
            .all()
        )
        for vuln in stale_vulns:
            vuln_dir = DATA_DIR / "jobs" / str(vuln.job_id) / "vulns" / str(vuln.id)
            for fname in _LOG_FILENAMES:
                p = vuln_dir / fname
                if p.exists() and (cutoff is None or _mtime_utc(p) < cutoff):
                    size = p.stat().st_size
                    p.unlink()
                    deleted_files.append(str(p))
                    freed_bytes += size

    # ── 3. 全局自动模式日志（按文件 mtime） ───────────────────────────────
    auto_dir = DATA_DIR / "auto"
    for fname in _LOG_FILENAMES:
        p = auto_dir / fname
        if p.exists() and (cutoff is None or _mtime_utc(p) < cutoff):
            size = p.stat().st_size
            p.unlink()
            deleted_files.append(str(p))
            freed_bytes += size

    return {
        "deleted_count": len(deleted_files),
        "freed_bytes": freed_bytes,
        "freed_mb": round(freed_bytes / (1024 * 1024), 2),
        "retention_days": retention_days,
        "cutoff": cutoff.isoformat() if cutoff else None,
        "skipped": False,
        "reason": None,
    }


def _mtime_utc(p: Path) -> datetime:
    return datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc)


# ── 后台定时清理线程 ────────────────────────────────────────────────────────

_cleaner_thread: threading.Thread | None = None
_stop_event = threading.Event()
_INTERVAL_HOURS = 6  # 每 6 小时检查一次


def _cleaner_loop() -> None:
    logger.info("[log_cleaner] 定时清理线程已启动（间隔 %dh）", _INTERVAL_HOURS)
    while not _stop_event.wait(timeout=_INTERVAL_HOURS * 3600):
        try:
            from ..models import AppSettings, SessionLocal

            with SessionLocal() as db:
                row = db.query(AppSettings).first()
                days = int(getattr(row, "log_retention_days", 0) or 0)

            if days > 0:  # 0 = 禁用自动清理
                result = run_cleanup(days)
                logger.info(
                    "[log_cleaner] 自动清理完成：删除 %d 个文件，释放 %.2f MB",
                    result["deleted_count"],
                    result["freed_mb"],
                )
        except Exception:  # noqa: BLE001
            logger.exception("[log_cleaner] 自动清理出错")


def start_background_cleaner() -> None:
    global _cleaner_thread
    if _cleaner_thread and _cleaner_thread.is_alive():
        return
    _stop_event.clear()
    _cleaner_thread = threading.Thread(target=_cleaner_loop, daemon=True, name="log-cleaner")
    _cleaner_thread.start()


def stop_background_cleaner() -> None:
    _stop_event.set()
