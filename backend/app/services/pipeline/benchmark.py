"""Benchmark 跑分编排：克隆隔离 Job，独立开关，串行队列。"""

from __future__ import annotations

import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from typing import Any

from sqlalchemy.orm import joinedload

from ...config import settings as app_settings
from ...models import ComponentJob, PhaseRun, SessionLocal, Vulnerability
from .. import paths
from ..benchmark_context import BenchmarkOverlay, use_overlay
from .. import benchmark_store as store
from ..live_log import live_log
from ..metrics import (
    append_metric_event,
    phase_attempt_counts,
    phase_durations_seconds,
    phase_tokens,
    phase_tokens_detail,
)
from .manager import pipeline_manager
from .review import is_review_exhausted_failure
from .util import is_commentary_loop_failure, lab_name_slug, load_json_file
from ..docker_service import docker_service


def _naming_prefix(run_id: str) -> str:
    short = run_id.replace("-", "")[:8]
    return f"autopoc-bm{short}"


_IN_FLIGHT_STATUSES = frozenset(
    {
        "docker_building",
        "docker_ready",
        "poc_running",
        "pending_review",
        "review_rejected",
        "failed",  # cancel 路径会短暂标 failed，暂停快照仍计入
    }
)


class BenchmarkRunner:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._pause = threading.Event()  # set = paused
        # 暂停或停止时置位，用于打断当前 Codex；继续时清除（停止保持置位）
        self._abort = threading.Event()
        self._active: dict[str, Any] | None = None
        self._start_auto_after = False

    def is_running(self) -> bool:
        with self._lock:
            t = self._thread
            return t is not None and t.is_alive()

    def is_stopping(self) -> bool:
        return self.is_running() and self._stop.is_set()

    def is_paused(self) -> bool:
        return (
            self.is_running()
            and self._pause.is_set()
            and not self._stop.is_set()
        )

    def status(self) -> dict[str, Any]:
        active = store.load_active() or self._active or {}
        if active:
            active = store.enrich_run_vuln_statuses(dict(active))
            if active:
                active["paused"] = self.is_paused()
                active["stopping"] = self.is_stopping()
        return {
            "running": self.is_running(),
            "stopping": self.is_stopping(),
            "paused": self.is_paused(),
            "active": active or None,
        }

    def _patch_active(self, **fields: Any) -> None:
        active = store.load_active() or {}
        if not active:
            return
        active.update(fields)
        self._active = active
        store.save_active(active)

    def _wait_if_paused(self) -> bool:
        """暂停时阻塞；收到停止则立刻返回 False。True = 可继续。"""
        while self._pause.is_set() and not self._stop.is_set():
            if self._stop.wait(0.4):
                return False
        return not self._stop.is_set()

    def _cancel_codex(self) -> None:
        try:
            from ..codex_runner import codex_runner

            codex_runner.cancel_all()
        except Exception:  # noqa: BLE001
            pass

    def _await_phase_flush(self, *, timeout: float = 20.0) -> None:
        """等待被取消的 PhaseRun 落盘 token/耗时后再做暂停快照。"""
        active = store.load_active() or {}
        ids: list[int] = []
        for row in active.get("vulns") or []:
            if not isinstance(row, dict):
                continue
            try:
                ids.append(int(row["clone_id"]))
            except (KeyError, TypeError, ValueError):
                continue
        if not ids:
            return
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._stop.is_set():
                return
            with SessionLocal() as db:
                n = (
                    db.query(PhaseRun)
                    .filter(
                        PhaseRun.vulnerability_id.in_(ids),
                        PhaseRun.status == "running",
                    )
                    .count()
                )
            if n == 0:
                return
            time.sleep(0.25)

    def _collect_vuln_metrics(self, clone_id: int) -> dict[str, Any]:
        with SessionLocal() as db:
            vuln = db.get(Vulnerability, clone_id)
            durations = phase_durations_seconds(db, clone_id)
            tokens = phase_tokens(db, clone_id)
            tokens_detail = phase_tokens_detail(db, clone_id)
            attempts = phase_attempt_counts(db, clone_id)
            latest = (
                db.query(PhaseRun)
                .filter(PhaseRun.vulnerability_id == clone_id)
                .order_by(PhaseRun.id.desc())
                .first()
            )
            session_id = latest.codex_session if latest else None
            phase = latest.phase if latest else None
            phase_status = latest.status if latest else None
            status = str(vuln.status if vuln else "unknown")
            identifier = str(vuln.identifier if vuln else clone_id)
            component = str(vuln.component if vuln else "")
        duration_total = (
            float(durations["docker"])
            + float(durations["poc"])
            + float(durations["review"])
        )
        tokens_total = int((tokens_detail.get("total") or {}).get("total") or 0)
        if not tokens_total:
            tokens_total = (
                int(tokens["docker"])
                + int(tokens["poc"])
                + int(tokens["review"])
                + int(tokens["observer"])
            )
        return {
            "clone_id": clone_id,
            "identifier": identifier,
            "component": component,
            "status": status,
            "phase": phase,
            "phase_status": phase_status,
            "codex_session": session_id,
            "docker_attempts": attempts["docker"],
            "poc_attempts": attempts["poc"],
            "review_phase_runs": attempts["review"],
            "duration_docker_s": round(durations["docker"], 2),
            "duration_poc_s": round(durations["poc"], 2),
            "duration_review_s": round(durations["review"], 2),
            "duration_total_s": round(duration_total, 2),
            "tokens_docker": tokens["docker"],
            "tokens_poc": tokens["poc"],
            "tokens_review": tokens["review"],
            "tokens_observer": tokens["observer"],
            "tokens_total": tokens_total,
            "tokens_detail": tokens_detail,
        }

    def _build_pause_snapshot(self, run_id: str) -> dict[str, Any]:
        active = store.load_active() or {}
        rows: list[dict[str, Any]] = []
        for row in active.get("vulns") or []:
            if not isinstance(row, dict):
                continue
            try:
                clone_id = int(row["clone_id"])
            except (KeyError, TypeError, ValueError):
                continue
            status = str(row.get("status") or "")
            if status not in _IN_FLIGHT_STATUSES and status != "paused":
                # 仍采集进行中；终态/pending 用库状态再判一次
                with SessionLocal() as db:
                    v = db.get(Vulnerability, clone_id)
                    db_status = str(v.status if v else "")
                if db_status not in _IN_FLIGHT_STATUSES:
                    continue
            rows.append(self._collect_vuln_metrics(clone_id))
        totals = store.aggregate_run_totals(
            [
                {
                    **r,
                    "success": False,
                    "failure_reasons": [],
                }
                for r in rows
            ]
        )
        # 暂停快照关注进行中用量，不强调成功率
        return {
            "paused_at": store._utc_iso(),
            "run_id": run_id,
            "vulns": rows,
            "totals": {
                "vuln_count": len(rows),
                "duration_total_s": round(
                    sum(float(r.get("duration_total_s") or 0) for r in rows), 2
                ),
                "tokens_total": sum(int(r.get("tokens_total") or 0) for r in rows),
                "tokens_docker": sum(int(r.get("tokens_docker") or 0) for r in rows),
                "tokens_poc": sum(int(r.get("tokens_poc") or 0) for r in rows),
                "tokens_review": sum(int(r.get("tokens_review") or 0) for r in rows),
                "tokens_observer": sum(int(r.get("tokens_observer") or 0) for r in rows),
                "tokens_detail": totals.get("tokens_detail"),
            },
        }

    def _persist_pause_snapshot(self, run_id: str, snap: dict[str, Any]) -> None:
        self._patch_active(paused=True, stopping=False, pause_snapshot=snap)
        summary = store._read_json(paths.benchmark_run_summary_path(run_id), {})
        if isinstance(summary, dict):
            pauses = list(summary.get("pauses") or [])
            pauses.append(snap)
            summary["pauses"] = pauses
            store.write_run_summary(run_id, summary)
        append_metric_event(
            {
                "event": "benchmark_pause",
                "benchmark_run_id": run_id,
                **(snap.get("totals") or {}),
                "vulns": [
                    {
                        "clone_id": v.get("clone_id"),
                        "identifier": v.get("identifier"),
                        "status": v.get("status"),
                        "phase": v.get("phase"),
                        "codex_session": v.get("codex_session"),
                        "duration_total_s": v.get("duration_total_s"),
                        "tokens_total": v.get("tokens_total"),
                    }
                    for v in (snap.get("vulns") or [])
                ],
            }
        )

    def _mark_pause_resumed(self, run_id: str) -> None:
        summary = store._read_json(paths.benchmark_run_summary_path(run_id), {})
        if not isinstance(summary, dict):
            return
        pauses = list(summary.get("pauses") or [])
        if pauses and isinstance(pauses[-1], dict) and not pauses[-1].get("resumed_at"):
            pauses[-1]["resumed_at"] = store._utc_iso()
            summary["pauses"] = pauses
            store.write_run_summary(run_id, summary)

    def _restore_status_after_pause(
        self, run_id: str, clone_id: int, phase: str
    ) -> None:
        status = "docker_building" if phase == "docker" else "poc_running"
        with SessionLocal() as db:
            v = db.get(Vulnerability, clone_id)
            if v is not None:
                err = str(v.error or "")
                if v.status == "failed" or "取消" in err:
                    v.status = status
                    v.error = None
                    db.commit()
        store.patch_active_vuln_status(run_id, clone_id, status=status)

    def pause(self) -> bool:
        if not self.is_running() or self._stop.is_set():
            return False
        if self._pause.is_set():
            return True
        self._pause.set()
        self._abort.set()
        self._cancel_codex()
        self._patch_active(paused=True, stopping=False)
        active = store.load_active() or {}
        run_id = str(active.get("run_id") or "")
        if run_id:
            live_log.append_benchmark(
                run_id,
                "已暂停：正在取消当前 Codex，落盘指标后等待继续（接续 session）",
                level="WARNING",
            )
        # 等 PhaseRun 写完 token/耗时再快照
        self._await_phase_flush()
        if run_id and self._pause.is_set() and not self._stop.is_set():
            snap = self._build_pause_snapshot(run_id)
            self._persist_pause_snapshot(run_id, snap)
            totals = snap.get("totals") or {}
            live_log.append_benchmark(
                run_id,
                f"暂停快照 vulns={totals.get('vuln_count', 0)} "
                f"tokens={totals.get('tokens_total', 0)} "
                f"duration_s={totals.get('duration_total_s', 0)}",
                level="INFO",
            )
        return True

    def resume(self) -> bool:
        if not self.is_running():
            return False
        if not self._pause.is_set():
            return True
        # 先清 abort 再清 pause，避免唤醒后立刻再次被 abort
        if not self._stop.is_set():
            self._abort.clear()
        self._pause.clear()
        active = store.load_active() or {}
        run_id = str(active.get("run_id") or "")
        if run_id:
            self._mark_pause_resumed(run_id)
        self._patch_active(paused=False, pause_snapshot=None)
        if run_id:
            live_log.append_benchmark(
                run_id, "已继续跑分：中断阶段将接续 Codex session"
            )
            append_metric_event(
                {
                    "event": "benchmark_resume",
                    "benchmark_run_id": run_id,
                }
            )
        return True

    def stop(self) -> None:
        self._stop.set()
        self._abort.set()
        self._pause.clear()  # 解除暂停等待，让各线程响应停止
        self._cancel_codex()
        active = store.load_active() or {}
        if active:
            active["stopping"] = True
            active["paused"] = False
            store.save_active(active)
            run_id = active.get("run_id")
            if run_id:
                live_log.append_benchmark(
                    str(run_id), "收到停止请求", level="WARNING"
                )

    def start_queue(
        self, *, from_index: int = 0, start_auto_after: bool = False
    ) -> bool:
        items = store.load_queue()
        if from_index < 0 or from_index >= len(items):
            return False
        return self._start(
            mode="queue",
            queue_items=items[from_index:],
            queue_offset=from_index,
            start_auto_after=start_auto_after,
        )

    def start_once(
        self,
        *,
        suite_id: str,
        switches: dict[str, bool],
        label: str | None = None,
        start_auto_after: bool = False,
    ) -> bool:
        item = {
            "id": store.new_id("q-"),
            "suite_id": suite_id,
            "label": label,
            "switches": store.normalize_switches(switches),
        }
        return self._start(
            mode="once",
            queue_items=[item],
            queue_offset=0,
            start_auto_after=start_auto_after,
        )

    def _start(
        self,
        *,
        mode: str,
        queue_items: list[dict[str, Any]],
        queue_offset: int,
        start_auto_after: bool = False,
    ) -> bool:
        if pipeline_manager.is_auto_running():
            return False
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            if not queue_items:
                return False
            self._stop.clear()
            self._pause.clear()
            self._abort.clear()
            self._start_auto_after = bool(start_auto_after)
            t = threading.Thread(
                target=self._run_queue,
                args=(mode, queue_items, queue_offset),
                daemon=True,
                name="benchmark-runner",
            )
            self._thread = t
            t.start()
        return True

    def _kick_auto_after_benchmark(self) -> None:
        """跑分线程退出后启动自动模式（默认严重度 critical/high/medium）。"""
        from ...schemas import DEFAULT_AUTO_SEVERITIES

        try:
            live_log.append_auto(
                "Benchmark 跑分结束，自动启动全局自动模式",
                source="system",
            )
        except Exception:  # noqa: BLE001
            pass
        try:
            ok = pipeline_manager.start_auto_pipeline(
                severities=list(DEFAULT_AUTO_SEVERITIES),
                produce_enten=False,
                custom_names=[],
            )
            if not ok:
                live_log.append_auto(
                    "Benchmark 结束后未能启动自动模式（可能已在运行）",
                    source="system",
                    level="WARNING",
                )
        except Exception as exc:  # noqa: BLE001
            try:
                live_log.append_auto(
                    f"Benchmark 结束后启动自动模式失败：{exc}",
                    source="system",
                    level="ERROR",
                )
            except Exception:  # noqa: BLE001
                pass

    def _run_queue(
        self,
        mode: str,
        queue_items: list[dict[str, Any]],
        queue_offset: int,
    ) -> None:
        want_auto = False
        # 同一次启动（队列或多开关对比）共用 batch_id，结果页合并展示
        batch_id = store.new_id("batch-")
        queue_total = queue_offset + len(queue_items)
        try:
            for i, item in enumerate(queue_items):
                if not self._wait_if_paused():
                    break
                suite = store.get_suite(str(item.get("suite_id") or ""))
                if not suite:
                    continue
                switches = store.normalize_switches(item.get("switches"))
                label = item.get("label") or suite.get("name") or item.get("suite_id")
                run_id = store.new_id("run-")
                queue_index = queue_offset + i
                active = {
                    "mode": mode,
                    "run_id": run_id,
                    "batch_id": batch_id,
                    "queue_index": queue_index,
                    "queue_total": queue_total,
                    "queue_item_id": item.get("id"),
                    "suite_id": suite.get("id"),
                    "suite_type": suite.get("type"),
                    "suite_name": suite.get("name"),
                    "label": label,
                    "switches": switches,
                    "status": "running",
                    "stopping": False,
                    "paused": self._pause.is_set(),
                    "start_auto_after": bool(self._start_auto_after),
                    "started_at": store._utc_iso(),
                }
                self._active = active
                store.save_active(active)
                q_idx = queue_index + 1
                try:
                    # 每个队列项开跑前单独清镜像，保证各项平等冷启动（非整队列只清一次）
                    vuln_ids = [int(x) for x in (suite.get("vuln_ids") or [])]
                    with SessionLocal() as db:
                        purge_info = self._purge_preset_lab_images(db, vuln_ids)
                    live_log.append_benchmark(
                        run_id,
                        f"队列项 {q_idx}/{queue_total}「{label}」开跑前镜像清理"
                        f"（保证平等冷启动）："
                        f"deleted={purge_info.get('images_deleted_count', 0)} "
                        f"skipped_base={len(purge_info.get('images_skipped') or [])} "
                        f"containers={sum(1 for c in (purge_info.get('containers_removed') or []) if c.get('status') == 'removed')}"
                        + (
                            f" error={purge_info.get('error')}"
                            if purge_info.get("error")
                            else ""
                        ),
                        level="WARNING" if purge_info.get("error") else "INFO",
                    )
                    self._run_suite(
                        run_id,
                        suite,
                        switches,
                        label=str(label or ""),
                        batch_id=batch_id,
                        queue_index=queue_index,
                        queue_total=queue_total,
                        mode=mode,
                    )
                except Exception as exc:  # noqa: BLE001
                    live_log.append_benchmark(
                        run_id, f"跑分异常：{exc}", level="ERROR"
                    )
                    summary = store._read_json(
                        paths.benchmark_run_summary_path(run_id), {}
                    )
                    if isinstance(summary, dict):
                        summary["status"] = "error"
                        summary["error"] = str(exc)
                        summary["finished_at"] = store._utc_iso()
                        summary.setdefault("batch_id", batch_id)
                        summary.setdefault("queue_index", queue_index)
                        summary.setdefault("queue_total", queue_total)
                        summary.setdefault("mode", mode)
                        store.write_run_summary(run_id, summary)
                if self._stop.is_set():
                    break
        finally:
            want_auto = bool(self._start_auto_after) and not self._stop.is_set()
            self._start_auto_after = False
            store.save_active(None)
            self._active = None
            with self._lock:
                # 让 is_running() 立刻为 False，便于互斥启动自动模式
                if self._thread is threading.current_thread():
                    self._thread = None
            if want_auto:
                self._kick_auto_after_benchmark()

    def _run_suite(
        self,
        run_id: str,
        suite: dict[str, Any],
        switches: dict[str, bool],
        *,
        label: str,
        batch_id: str | None = None,
        queue_index: int = 0,
        queue_total: int = 1,
        mode: str = "once",
    ) -> None:
        suite_type = str(suite.get("type") or "custom")
        vuln_ids = [int(x) for x in (suite.get("vuln_ids") or [])]
        memory_root = paths.benchmark_run_memory_root(run_id)
        workspace_root = paths.benchmark_run_workspace(run_id)
        overlay = BenchmarkOverlay(
            run_id=run_id,
            docker_memory_enabled=bool(switches["docker_memory"]),
            poc_memory_enabled=bool(switches["poc_memory"]),
            reviewer_enabled=bool(switches["reviewer"]),
            poc_observer_enabled=bool(switches["observer"]),
            memory_root=memory_root,
            naming_prefix=_naming_prefix(run_id),
            workspace_root=workspace_root,
        )

        live_log.append_benchmark(
            run_id,
            f"开始跑分「{label}」switches={switches}",
        )

        with SessionLocal() as db:
            ok, msgs, groups = store.validate_suite_selection(
                db, suite_type=None, vuln_ids=vuln_ids
            )
            if not ok:
                raise RuntimeError("套件校验失败：" + "；".join(msgs))

            # 镜像清理已在 _run_queue 每个队列项开跑前执行（保证平等冷启动）

            job = ComponentJob(
                component=f"benchmark:{run_id}",
                mode="benchmark",
                input_text=f"benchmark suite={suite.get('id')} run={run_id}",
                status="running",
            )
            db.add(job)
            db.flush()

            clones: list[dict[str, Any]] = []
            for comp, source_ids in groups.items():
                for source_id in source_ids:
                    src = db.get(Vulnerability, source_id)
                    if src is None:
                        continue
                    clone = Vulnerability(
                        job_id=job.id,
                        identifier=src.identifier,
                        title=src.title,
                        summary=src.summary,
                        component=src.component,
                        vuln_type=src.vuln_type,
                        severity=src.severity,
                        source_url=src.source_url,
                        affected_versions=src.affected_versions,
                        aliases=src.aliases,
                        status="discovered",
                        review_rounds=0,
                        review_forced_pass=False,
                    )
                    db.add(clone)
                    db.flush()
                    clones.append(
                        {
                            "source_id": source_id,
                            "clone_id": clone.id,
                            "identifier": clone.identifier,
                            "component": comp,
                            "vuln_type": clone.vuln_type,
                            "severity": clone.severity,
                        }
                    )
            db.commit()
            job_id = job.id

        # 产物落到 runs/{run_id}/workspace；指针供无 overlay 的 API/日志读取
        paths.bind_benchmark_job_workspace(job_id, run_id)
        live_log.append_benchmark(
            run_id,
            f"工作区已绑定 job_id={job_id} → {workspace_root}",
        )

        manifest = {
            "run_id": run_id,
            "suite_id": suite.get("id"),
            "suite_type": suite_type,
            "suite_name": suite.get("name"),
            "label": label,
            "switches": switches,
            "batch_id": batch_id,
            "queue_index": queue_index,
            "queue_total": queue_total,
            "mode": mode,
            "job_id": job_id,
            "workspace": str(workspace_root),
            "naming_prefix": overlay.naming_prefix,
            "vulns": clones,
            "started_at": store._utc_iso(),
        }
        store.write_run_manifest(run_id, manifest)
        summary: dict[str, Any] = {
            "run_id": run_id,
            "suite_id": suite.get("id"),
            "suite_type": suite_type,
            "suite_name": suite.get("name"),
            "label": label,
            "switches": switches,
            "batch_id": batch_id,
            "queue_index": queue_index,
            "queue_total": queue_total,
            "mode": mode,
            "job_id": job_id,
            "status": "running",
            "started_at": manifest["started_at"],
            "vulns": [
                {
                    "clone_id": c["clone_id"],
                    "source_id": c["source_id"],
                    "identifier": c["identifier"],
                    "component": c["component"],
                    "status": "pending",
                }
                for c in clones
            ],
        }
        store.write_run_summary(run_id, summary)

        # 供前端按漏洞切换 Codex 日志
        active = store.load_active() or {}
        if str(active.get("run_id") or "") == run_id:
            active["vulns"] = summary["vulns"]
            active["job_id"] = job_id
            self._active = active
            store.save_active(active)

        max_resumes = int(getattr(app_settings, "auto_max_resumes", 2) or 2)
        results: list[dict[str, Any]] = []

        with use_overlay(overlay):
            # 同 component 按选题顺序串行（便于 Memory 累积）；不同 component 并行
            comp_lists: dict[str, list[dict[str, Any]]] = {}
            for c in clones:
                comp_lists.setdefault(c["component"], []).append(c)

            def run_component(comp: str, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
                out: list[dict[str, Any]] = []
                with use_overlay(overlay):
                    for item in items:
                        if not self._wait_if_paused():
                            break
                        out.append(
                            self._process_clone(
                                run_id,
                                job_id,
                                item,
                                max_resumes=max_resumes,
                                suite_type=suite_type,
                                switches=switches,
                            )
                        )
                return out

            with ThreadPoolExecutor(max_workers=max(1, len(comp_lists))) as pool:
                futs = {
                    pool.submit(run_component, comp, items): comp
                    for comp, items in comp_lists.items()
                }
                pending = set(futs)
                while pending:
                    done, pending = wait(pending, return_when=FIRST_COMPLETED, timeout=1.0)
                    for fut in done:
                        try:
                            results.extend(fut.result())
                        except Exception as exc:  # noqa: BLE001
                            live_log.append_benchmark(
                                run_id, f"组件任务失败：{exc}", level="ERROR"
                            )
                    if self._stop.is_set():
                        for fut in pending:
                            fut.cancel()
                        break

        # 关 job
        with SessionLocal() as db:
            job = db.get(ComponentJob, job_id)
            if job:
                job.status = "cancelled" if self._stop.is_set() else "completed"
                db.commit()

        totals = store.aggregate_run_totals(results)
        summary.update(
            {
                "status": "cancelled" if self._stop.is_set() else "completed",
                "finished_at": store._utc_iso(),
                "totals": totals,
                "vulns": [
                    {
                        "clone_id": r.get("clone_id"),
                        "source_id": r.get("source_id"),
                        "identifier": r.get("identifier"),
                        "component": r.get("component"),
                        "status": r.get("status"),
                        "success": r.get("success"),
                        "failure_reasons": r.get("failure_reasons"),
                    }
                    for r in results
                ],
            }
        )
        store.write_run_summary(run_id, summary)
        append_metric_event(
            {
                "event": "benchmark_end",
                "benchmark_run_id": run_id,
                "suite_type": suite_type,
                "suite_id": suite.get("id"),
                "switches": switches,
                "status": summary["status"],
                **totals,
            }
        )
        live_log.append_benchmark(
            run_id,
            f"跑分结束 status={summary['status']} "
            f"success={totals.get('success_count')}/{totals.get('vuln_count')} "
            f"tokens={totals.get('tokens_total')} "
            f"duration_s={totals.get('duration_total_s')}",
        )

    def _purge_preset_lab_images(
        self, db: Any, source_vuln_ids: list[int]
    ) -> dict[str, Any]:
        """根据预设源漏洞收集 image / slug，调用 docker 清理。

        同时扫历史 benchmark workspace 的 env.json（同 identifier），避免上一队列项
        构建的镜像只写在克隆目录、导致后续队列项误热启动。
        """
        slugs: set[str] = set()
        image_refs: set[str] = set()
        identifiers: list[str] = []
        primary_ids: list[str | None] = []

        rows = (
            db.query(Vulnerability)
            .options(joinedload(Vulnerability.docker_env))
            .filter(Vulnerability.id.in_([int(x) for x in source_vuln_ids]))
            .all()
        )
        for src in rows:
            ident = str(src.identifier or "")
            identifiers.append(ident)
            slug = lab_name_slug(ident, src.id)
            if slug:
                slugs.add(slug)
            # CVE 小写也作为匹配针（镜像 tag 常用）
            cve = (ident or "").strip().lower()
            if cve.startswith("cve-"):
                slugs.add(cve)

            env = src.docker_env
            primary_ids.append(env.container_id if env else None)
            if env and env.image:
                image_refs.add(str(env.image).strip())

            self._collect_env_image_refs(
                paths.docker_dir(src.job_id, src.id) / "env.json", image_refs
            )

        ident_set = {i.strip().lower() for i in identifiers if i and i.strip()}
        if ident_set:
            self._collect_prior_benchmark_image_refs(ident_set, image_refs)

        try:
            return docker_service.purge_lab_images_for_benchmark(
                slugs=slugs,
                image_refs=image_refs,
                identifiers=identifiers,
                primary_container_ids=primary_ids,
            )
        except Exception as exc:  # noqa: BLE001
            return {
                "ok": False,
                "error": str(exc),
                "containers_removed": [],
                "images_removed": [],
                "images_skipped": [],
                "images_deleted_count": 0,
            }

    @staticmethod
    def _collect_env_image_refs(env_path: Any, image_refs: set[str]) -> None:
        meta = load_json_file(env_path) or {}
        if not isinstance(meta, dict):
            return
        for key in ("image", "app_image", "build_tag"):
            val = meta.get(key)
            if isinstance(val, str) and val.strip():
                image_refs.add(val.strip())

    def _collect_prior_benchmark_image_refs(
        self, ident_set: set[str], image_refs: set[str]
    ) -> None:
        """从历史跑分 workspace 收集同 identifier 的镜像引用。"""
        runs_root = paths.benchmark_runs_dir()
        if not runs_root.is_dir():
            return
        for run_dir in runs_root.iterdir():
            if not run_dir.is_dir():
                continue
            vulns_root = run_dir / "workspace" / "vulns"
            if not vulns_root.is_dir():
                continue
            for vuln_dir in vulns_root.iterdir():
                if not vuln_dir.is_dir():
                    continue
                meta = load_json_file(vuln_dir / "vuln.json") or {}
                ident = ""
                if isinstance(meta, dict):
                    ident = str(meta.get("identifier") or "").strip().lower()
                if not ident or ident not in ident_set:
                    continue
                self._collect_env_image_refs(vuln_dir / "docker" / "env.json", image_refs)

    def _run_phase_pausable(
        self,
        run_id: str,
        job_id: int,
        vuln_id: int,
        phase: str,
        *,
        max_resumes: int,
        identifier: str,
    ) -> tuple[bool, int]:
        """
        与自动模式重试策略一致，额外支持暂停：
        - 暂停会经 _abort 取消当前 Codex（不计入失败）
        - 继续后优先接续同一 Codex session
        """
        with SessionLocal() as db:
            sem = pipeline_manager._semaphore(db)

        attempts = 0
        failure_count = 0
        force_session_resume = False

        while True:
            if self._stop.is_set():
                return False, attempts
            if not self._wait_if_paused():
                return False, attempts
            # 继续后 abort 应由 resume() 清掉；防御性再清一次
            if not self._stop.is_set() and not self._pause.is_set():
                self._abort.clear()

            attempts += 1
            if force_session_resume:
                resume: bool | None = True
                label = "暂停后接续 session"
                force_session_resume = False
            else:
                loop_force_fresh = pipeline_manager._latest_phase_was_commentary_loop(
                    vuln_id, phase
                )
                has_outputs = pipeline_manager._phase_has_real_outputs(
                    job_id, vuln_id, phase
                )
                if loop_force_fresh or has_outputs:
                    resume = False
                    if loop_force_fresh:
                        if failure_count == 0:
                            label = "新开（commentary死循环）"
                        else:
                            label = (
                                f"新开重试（commentary死循环，"
                                f"第 {failure_count}/{max_resumes} 次）"
                            )
                    elif failure_count == 0:
                        label = "新开（有产出）"
                    else:
                        label = (
                            f"新开重试（有产出，第 {failure_count}/{max_resumes} 次）"
                        )
                else:
                    resume = True
                    if failure_count == 0:
                        label = "接续（无产出）"
                    else:
                        label = (
                            f"接续重试（无产出，第 {failure_count}/{max_resumes} 次）"
                        )

            live_log.append_benchmark(
                run_id, f"{identifier} {phase} {label}", level="INFO"
            )
            with sem:
                if phase == "docker":
                    ok = pipeline_manager._phase_docker(
                        vuln_id, resume=resume, cancel_event=self._abort
                    )
                else:
                    ok = pipeline_manager._phase_poc(
                        vuln_id, resume=resume, cancel_event=self._abort
                    )

            if ok:
                return True, attempts

            if self._stop.is_set():
                live_log.append_benchmark(
                    run_id,
                    f"{identifier} {phase} 用户停止，不计入失败次数",
                    level="WARNING",
                )
                return False, attempts

            if phase == "poc":
                with SessionLocal() as db:
                    row = db.get(Vulnerability, vuln_id)
                    exhausted = bool(
                        row
                        and is_review_exhausted_failure(row.status, row.error)
                    )
                if exhausted:
                    live_log.append_benchmark(
                        run_id,
                        f"{identifier} {phase} 审核打回已达上限，标记失败，不再重试",
                        level="WARNING",
                    )
                    return False, attempts

            if self._pause.is_set():
                self._restore_status_after_pause(run_id, vuln_id, phase)
                live_log.append_benchmark(
                    run_id,
                    f"{identifier} {phase} 已暂停中断，等待继续后接续 session",
                    level="WARNING",
                )
                force_session_resume = True
                continue

            failure_count += 1
            if failure_count > max_resumes:
                break
            loop_force_fresh = pipeline_manager._latest_phase_was_commentary_loop(
                vuln_id, phase
            )
            has_outputs = pipeline_manager._phase_has_real_outputs(
                job_id, vuln_id, phase
            )
            if loop_force_fresh:
                retry_verb = "新开重试（commentary死循环）"
            elif has_outputs:
                retry_verb = "新开重试（有产出）"
            else:
                retry_verb = "接续重试（无产出）"
            live_log.append_benchmark(
                run_id,
                f"{identifier} {phase} 失败，准备{retry_verb} "
                f"({failure_count}/{max_resumes})",
                level="WARNING",
            )

        return False, attempts

    def _process_clone(
        self,
        run_id: str,
        job_id: int,
        item: dict[str, Any],
        *,
        max_resumes: int,
        suite_type: str,
        switches: dict[str, bool],
    ) -> dict[str, Any]:
        clone_id = int(item["clone_id"])
        identifier = str(item["identifier"])
        component = str(item.get("component") or "")

        cancelled = False
        docker_ok = False
        poc_ok = False
        failure_reasons: list[str] = []
        commentary = False

        if not self._wait_if_paused():
            cancelled = True
        else:
            live_log.append_benchmark(run_id, f"开始 {identifier} ({component})")
            store.patch_active_vuln_status(run_id, clone_id, status="docker_building")
            docker_ok, _ = self._run_phase_pausable(
                run_id,
                job_id,
                clone_id,
                "docker",
                max_resumes=max_resumes,
                identifier=identifier,
            )
            if self._stop.is_set() and not docker_ok:
                cancelled = True
            elif not docker_ok:
                failure_reasons.append("docker_failed")
                if self._latest_commentary(clone_id, "docker"):
                    failure_reasons.append("commentary_loop")
                    commentary = True
                failure_reasons.append("max_retries")
                with SessionLocal() as db:
                    v = db.get(Vulnerability, clone_id)
                    if v and v.status not in ("completed", "failed", "skipped"):
                        v.status = "skipped"
                        v.error = f"benchmark：docker 失败（已重试 {max_resumes} 次）"
                        db.commit()
                store.patch_active_vuln_status(run_id, clone_id, status="skipped", success=False)

        if docker_ok and self._wait_if_paused():
            store.patch_active_vuln_status(run_id, clone_id, status="poc_running")
            poc_ok, _ = self._run_phase_pausable(
                run_id,
                job_id,
                clone_id,
                "poc",
                max_resumes=max_resumes,
                identifier=identifier,
            )
            if self._stop.is_set() and not poc_ok:
                cancelled = True
            elif not poc_ok:
                with SessionLocal() as db:
                    v = db.get(Vulnerability, clone_id)
                    exhausted = bool(
                        v and is_review_exhausted_failure(v.status, v.error)
                    )
                if exhausted:
                    failure_reasons.append("review_exhausted")
                else:
                    failure_reasons.append("poc_failed")
                    if self._latest_commentary(clone_id, "poc"):
                        failure_reasons.append("commentary_loop")
                        commentary = True
                    failure_reasons.append("max_retries")
                    with SessionLocal() as db:
                        v = db.get(Vulnerability, clone_id)
                        if v and v.status not in ("completed", "failed", "skipped"):
                            v.status = "skipped"
                            v.error = f"benchmark：poc 失败（已重试 {max_resumes} 次）"
                            db.commit()
                    store.patch_active_vuln_status(
                        run_id, clone_id, status="skipped", success=False
                    )
        elif docker_ok and self._stop.is_set():
            cancelled = True

        if cancelled:
            failure_reasons.append("cancelled")
            store.patch_active_vuln_status(run_id, clone_id, status="skipped", success=False)

        # 停容器
        try:
            pipeline_manager._stop_vuln_container(job_id, clone_id)
        except Exception:  # noqa: BLE001
            pass

        with SessionLocal() as db:
            vuln = (
                db.query(Vulnerability)
                .options(joinedload(Vulnerability.job))
                .filter(Vulnerability.id == clone_id)
                .first()
            )
            attempts = phase_attempt_counts(db, clone_id)
            durations = phase_durations_seconds(db, clone_id)
            tokens = phase_tokens(db, clone_id)
            tokens_detail = phase_tokens_detail(db, clone_id)
            status = str(vuln.status if vuln else "unknown")
            review_rounds = int(getattr(vuln, "review_rounds", 0) or 0) if vuln else 0
            forced = bool(getattr(vuln, "review_forced_pass", False)) if vuln else False
            success = status == "completed" and poc_ok

            # review rejects from phase runs
            reject_n = (
                db.query(PhaseRun)
                .filter(
                    PhaseRun.vulnerability_id == clone_id,
                    PhaseRun.phase == "review",
                    PhaseRun.status.in_(("failed", "succeeded_with_warnings")),
                )
                .count()
            )
            # Prefer counting from review_rounds
            if review_rounds > 0:
                failure_reasons.append("review_reject")
            if forced:
                failure_reasons.append("review_forced_pass")
            if vuln and is_review_exhausted_failure(status, vuln.error):
                failure_reasons.append("review_exhausted")

            # dedupe reasons preserve order
            seen: set[str] = set()
            reasons: list[str] = []
            for r in failure_reasons:
                if r not in seen:
                    seen.add(r)
                    reasons.append(r)

            duration_total = (
                float(durations["docker"])
                + float(durations["poc"])
                + float(durations["review"])
            )
            tokens_total = int((tokens_detail.get("total") or {}).get("total") or 0)
            if not tokens_total:
                tokens_total = (
                    int(tokens["docker"])
                    + int(tokens["poc"])
                    + int(tokens["review"])
                    + int(tokens["observer"])
                )
            result = {
                "clone_id": clone_id,
                "source_id": item.get("source_id"),
                "identifier": identifier,
                "component": component,
                "vuln_type": item.get("vuln_type"),
                "status": status,
                "success": success,
                "cancelled": cancelled,
                "commentary_loop": commentary,
                "review_rounds": review_rounds,
                "review_forced_pass": forced,
                "review_phase_hint": reject_n,
                "failure_reasons": reasons,
                "docker_attempts": attempts["docker"],
                "poc_attempts": attempts["poc"],
                "review_phase_runs": attempts["review"],
                "duration_docker_s": round(durations["docker"], 2),
                "duration_poc_s": round(durations["poc"], 2),
                "duration_review_s": round(durations["review"], 2),
                "duration_total_s": round(duration_total, 2),
                "tokens_docker": tokens["docker"],
                "tokens_poc": tokens["poc"],
                "tokens_review": tokens["review"],
                "tokens_observer": tokens["observer"],
                "tokens_total": tokens_total,
                "tokens_detail": tokens_detail,
                "finished_at": store._utc_iso(),
            }
            store.write_vuln_result(run_id, clone_id, result)
            store.patch_active_vuln_status(
                run_id, clone_id, status=status, success=success
            )
            append_metric_event(
                {
                    "event": "benchmark_vuln_done",
                    "benchmark_run_id": run_id,
                    "suite_type": suite_type,
                    "switches": switches,
                    "cohort": f"benchmark:{run_id[:12]}",
                    "vuln_id": clone_id,
                    "source_vuln_id": item.get("source_id"),
                    "identifier": identifier,
                    "component": component,
                    "status": status,
                    "success": success,
                    "failure_reasons": reasons,
                    "docker_attempts": attempts["docker"],
                    "poc_attempts": attempts["poc"],
                    "review_rounds": review_rounds,
                    "review_phase_runs": attempts["review"],
                    "review_forced_pass": forced,
                    "duration_docker_s": result["duration_docker_s"],
                    "duration_poc_s": result["duration_poc_s"],
                    "duration_review_s": result["duration_review_s"],
                    "tokens_docker": tokens["docker"],
                    "tokens_poc": tokens["poc"],
                    "tokens_review": tokens["review"],
                    "tokens_observer": tokens["observer"],
                    "tokens_total": tokens_total,
                    "tokens_detail": tokens_detail,
                }
            )

        live_log.append_benchmark(
            run_id,
            f"结束 {identifier} success={success} status={status} "
            f"reasons={reasons or ['-']} tokens={tokens_total}",
            level="INFO" if success else "WARNING",
        )
        return result

    def _latest_commentary(self, vuln_id: int, phase: str) -> bool:
        with SessionLocal() as db:
            run = (
                db.query(PhaseRun)
                .filter(
                    PhaseRun.vulnerability_id == vuln_id,
                    PhaseRun.phase == phase,
                    PhaseRun.status != "running",
                )
                .order_by(PhaseRun.id.desc())
                .first()
            )
            if not run:
                return False
            return is_commentary_loop_failure(
                exit_code=run.exit_code, error=run.error
            )


benchmark_runner = BenchmarkRunner()
