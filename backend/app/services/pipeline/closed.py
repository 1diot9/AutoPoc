"""Closed-source job orchestration: after discover, auto-run poc (no docker)."""

from __future__ import annotations

from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from typing import Any

from sqlalchemy.orm import joinedload

from ...config import settings
from ...models import ComponentJob, SessionLocal, Vulnerability
from ..live_log import live_log
from .util import vuln_auto_sort_key


class ClosedSourceMixin:
    def _run_closed_job_pocs(self, job_id: int) -> None:
        """对本任务非 completed 漏洞依次/并发跑 poc（跳过 docker）。"""
        with SessionLocal() as db:
            job = db.get(ComponentJob, job_id)
            if not job:
                return
            job.status = "processing"
            job.error = None
            db.commit()
            live_log.append(
                job_id,
                "闭源判别完成，开始任务内自动 poc（无 docker）",
                source="pipeline",
                level="INFO",
            )

        pending = self._list_pending_closed_job_vulns(job_id)
        if not pending:
            with SessionLocal() as db:
                job = db.get(ComponentJob, job_id)
                if job:
                    job.status = "completed"
                    db.commit()
            live_log.append(
                job_id,
                "无待复现漏洞，闭源任务完成",
                source="pipeline",
                level="INFO",
            )
            return

        concurrency = self._auto_concurrency()
        live_log.append(
            job_id,
            f"待 poc {len(pending)} 条，并发上限 {concurrency}",
            source="pipeline",
            level="INFO",
        )

        ok_count = 0
        fail_count = 0
        fail_idents: list[str] = []

        def run_one(item: dict[str, Any]) -> tuple[bool, str]:
            vuln_id = int(item["vuln_id"])
            ident = str(item["identifier"])
            live_log.append(
                job_id,
                f"开始 poc：{ident}",
                source="pipeline",
                level="INFO",
            )
            max_resumes = max(0, int(settings.auto_max_resumes))
            attempts = 0
            for resume_idx in range(0, 1 + max_resumes):
                # 始终新开 session，避免接续死循环；完成度由 _phase_poc 注入
                resume = False
                attempts += 1
                with SessionLocal() as db:
                    sem = self._semaphore(db)
                with sem:
                    ok = self._phase_poc(vuln_id, resume=resume)
                if ok:
                    return True, ident
                if resume_idx >= max_resumes:
                    break
                live_log.append(
                    job_id,
                    f"{ident} poc 失败，准备新开重试 ({resume_idx + 1}/{max_resumes})",
                    source="pipeline",
                    level="WARNING",
                )
            live_log.append(
                job_id,
                f"{ident} poc 最终失败（尝试 {attempts} 次）",
                source="pipeline",
                level="ERROR",
            )
            return False, ident

        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            futures = {pool.submit(run_one, item): item for item in pending}
            while futures:
                done, _ = wait(futures, return_when=FIRST_COMPLETED)
                for fut in done:
                    futures.pop(fut, None)
                    try:
                        ok, ident = fut.result()
                    except Exception as exc:  # noqa: BLE001
                        ok, ident = False, "?"
                        live_log.append(
                            job_id,
                            f"poc 线程异常：{exc}",
                            source="pipeline",
                            level="ERROR",
                        )
                    if ok:
                        ok_count += 1
                    else:
                        fail_count += 1
                        fail_idents.append(ident)

        with SessionLocal() as db:
            job = db.get(ComponentJob, job_id)
            if not job:
                return
            remaining = (
                db.query(Vulnerability)
                .filter(
                    Vulnerability.job_id == job_id,
                    Vulnerability.status != "completed",
                )
                .count()
            )
            if remaining == 0 and fail_count == 0:
                job.status = "completed"
                job.error = None
                msg = f"闭源任务完成：成功 {ok_count} 条"
            elif ok_count > 0 and remaining > 0:
                job.status = "completed"
                job.error = (
                    f"部分失败：成功 {ok_count}，失败 {fail_count}"
                    + (f"（{', '.join(fail_idents[:8])}）" if fail_idents else "")
                )
                msg = job.error
            elif ok_count > 0:
                job.status = "completed"
                job.error = (
                    f"部分失败：成功 {ok_count}，失败 {fail_count}"
                    + (f"（{', '.join(fail_idents[:8])}）" if fail_idents else "")
                )
                msg = job.error
            else:
                job.status = "failed"
                job.error = (
                    f"闭源 poc 全部失败（{fail_count}）"
                    + (f"：{', '.join(fail_idents[:8])}" if fail_idents else "")
                )
                msg = job.error
            db.commit()

        live_log.append(
            job_id,
            msg,
            source="pipeline",
            level="INFO" if fail_count == 0 else "WARNING",
        )

    def _list_pending_closed_job_vulns(self, job_id: int) -> list[dict[str, Any]]:
        with SessionLocal() as db:
            vulns = (
                db.query(Vulnerability)
                .options(joinedload(Vulnerability.docker_env))
                .filter(
                    Vulnerability.job_id == job_id,
                    Vulnerability.status != "completed",
                )
                .all()
            )
            pending = list(vulns)
            pending.sort(key=vuln_auto_sort_key)
            return [
                {
                    "vuln_id": v.id,
                    "job_id": v.job_id,
                    "identifier": v.identifier,
                    "severity": v.severity,
                    "status": v.status,
                }
                for v in pending
            ]
