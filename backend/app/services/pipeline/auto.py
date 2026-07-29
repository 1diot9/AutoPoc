from __future__ import annotations

import json
import threading
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from typing import Any

from sqlalchemy.orm import joinedload

from ...config import settings
from ...models import SessionLocal, Vulnerability
from .. import paths
from ..codex_runner import codex_runner
from ..docker_service import docker_service
from ..live_log import live_log
from .util import vuln_auto_sort_key


class AutoMixin:
    def _persist_auto_summary(self, summary: dict[str, Any]) -> None:
        text = json.dumps(summary, ensure_ascii=False, indent=2)
        try:
            paths.auto_summary_path().write_text(text, encoding="utf-8")
        except OSError:
            pass

    def _auto_log(self, message: str, *, job_id: int | None = None, vuln_id: int | None = None) -> None:
        live_log.append_auto(message, source="pipeline")
        if job_id is not None and vuln_id is not None:
            live_log.append_vuln(job_id, vuln_id, message, source="pipeline")
        elif job_id is not None:
            live_log.append(job_id, message, source="pipeline")

    def _vuln_container_running(self, vuln: Vulnerability) -> bool:
        env = vuln.docker_env
        if not env or not env.container_id:
            return False
        try:
            return docker_service.container_status(env.container_id) == "running"
        except Exception:  # noqa: BLE001
            return False

    def _stop_vuln_container(self, job_id: int, vuln_id: int) -> dict[str, Any] | None:
        """自动模式完成后关闭该漏洞容器，释放槽位。"""
        with SessionLocal() as db:
            vuln = (
                db.query(Vulnerability)
                .options(joinedload(Vulnerability.docker_env))
                .filter(Vulnerability.id == vuln_id)
                .first()
            )
            if not vuln or not vuln.docker_env or not vuln.docker_env.container_id:
                return None
            env = vuln.docker_env
            cid = env.container_id
            name = env.container_name
            ident = vuln.identifier
            try:
                status = docker_service.stop(cid)
                env.status = status
                db.commit()
                self._auto_log(
                    f"已停止容器 {name or cid[:12]}（{ident}）",
                    job_id=job_id,
                    vuln_id=vuln_id,
                )
                return {
                    "vuln_id": vuln_id,
                    "identifier": ident,
                    "container_id": cid,
                    "container_name": name,
                    "status": status,
                }
            except Exception as exc:  # noqa: BLE001
                self._auto_log(
                    f"停止容器失败 {ident}: {exc}",
                    job_id=job_id,
                    vuln_id=vuln_id,
                )
                return {
                    "vuln_id": vuln_id,
                    "identifier": ident,
                    "container_id": cid,
                    "container_name": name,
                    "status": "error",
                    "error": str(exc),
                }

    def _run_phase_with_retries(
        self,
        job_id: int,
        vuln_id: int,
        phase: str,
        *,
        max_resumes: int,
        identifier: str,
    ) -> tuple[bool, int]:
        """
        首次自动接续（有 session 则续）；失败后最多强制接续 max_resumes 次。
        返回 (是否成功, 总尝试次数)。
        """
        with SessionLocal() as db:
            sem = self._semaphore(db)

        attempts = 0
        for resume_idx in range(0, 1 + max_resumes):
            if self._auto_stop.is_set():
                return False, attempts
            attempts += 1
            resume: bool | None = True if resume_idx > 0 else None
            label = "接续" if resume else "首次"
            self._auto_log(
                f"{identifier} {phase} {label}"
                + (f"（第 {resume_idx}/{max_resumes} 次接续）" if resume else ""),
                job_id=job_id,
                vuln_id=vuln_id,
            )
            with sem:
                if phase == "docker":
                    ok = self._phase_docker(
                        vuln_id, resume=resume, cancel_event=self._auto_stop
                    )
                else:
                    ok = self._phase_poc(
                        vuln_id, resume=resume, cancel_event=self._auto_stop
                    )
            if ok:
                return True, attempts
            if self._auto_stop.is_set():
                return False, attempts

            if resume_idx >= max_resumes:
                break
            self._auto_log(
                f"{identifier} {phase} 失败，准备接续 ({resume_idx + 1}/{max_resumes})",
                job_id=job_id,
                vuln_id=vuln_id,
            )

        return False, attempts

    def _list_pending_auto_vulns(self, *, exclude_ids: set[int] | None = None) -> list[dict[str, Any]]:
        """从全局漏洞列表动态取待处理项（非 completed，且未在本轮尝试过）。"""
        skip = exclude_ids or set()
        with SessionLocal() as db:
            vulns = (
                db.query(Vulnerability)
                .options(
                    joinedload(Vulnerability.docker_env),
                    joinedload(Vulnerability.artifact),
                )
                .filter(Vulnerability.status != "completed")
                .all()
            )
            pending = [v for v in vulns if v.id not in skip]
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

    def _auto_concurrency(self) -> int:
        with SessionLocal() as db:
            return max(1, int(self._get_limits(db).max_concurrent_vuln_phases))

    def _process_auto_vuln(
        self,
        item: dict[str, Any],
        *,
        max_resumes: int,
        mark,
        persist_current,
        remaining_hint: int,
    ) -> bool:
        """处理单条漏洞（docker → poc → 关容器）。返回 False 表示因停止请求中止。"""
        vuln_id = int(item["vuln_id"])
        job_id = int(item["job_id"])
        identifier = str(item["identifier"])

        with SessionLocal() as db:
            vuln = (
                db.query(Vulnerability)
                .options(
                    joinedload(Vulnerability.docker_env),
                    joinedload(Vulnerability.artifact),
                )
                .filter(Vulnerability.id == vuln_id)
                .first()
            )
            if not vuln:
                return True
            if vuln.status == "completed":
                mark(identifier, docker=True, poc=True)
                persist_current()
                self._auto_log(f"跳过已完成 {identifier}", job_id=job_id, vuln_id=vuln_id)
                return True
            docker_ok = self._vuln_container_running(vuln) or vuln.status == "docker_ready"

        self._auto_log(
            f"处理 {identifier}（剩余待处理约 {remaining_hint}）",
            job_id=job_id,
            vuln_id=vuln_id,
        )

        if not docker_ok:
            docker_ok, _ = self._run_phase_with_retries(
                job_id,
                vuln_id,
                "docker",
                max_resumes=max_resumes,
                identifier=identifier,
            )
            if self._auto_stop.is_set() and not docker_ok:
                return False
            if docker_ok:
                mark(identifier, docker=True)
                persist_current()
            else:
                with SessionLocal() as db:
                    vuln = db.get(Vulnerability, vuln_id)
                    if vuln:
                        vuln.status = "skipped"
                        vuln.error = (
                            f"自动模式：docker 失败，已接续 {max_resumes} 次后跳过"
                            + (f"；原错误：{vuln.error}" if vuln.error else "")
                        )
                        db.commit()
                self._stop_vuln_container(job_id, vuln_id)
                return True
        else:
            self._auto_log(
                f"{identifier} 靶场已就绪，跳过 docker 构建",
                job_id=job_id,
                vuln_id=vuln_id,
            )
            mark(identifier, docker=True)
            persist_current()

        poc_ok, _ = self._run_phase_with_retries(
            job_id,
            vuln_id,
            "poc",
            max_resumes=max_resumes,
            identifier=identifier,
        )
        if self._auto_stop.is_set() and not poc_ok:
            self._stop_vuln_container(job_id, vuln_id)
            return False

        if poc_ok:
            mark(identifier, poc=True)
            persist_current()
        else:
            with SessionLocal() as db:
                vuln = db.get(Vulnerability, vuln_id)
                if vuln:
                    vuln.status = "skipped"
                    vuln.error = (
                        f"自动模式：poc 失败，已接续 {max_resumes} 次后跳过"
                        + (f"；原错误：{vuln.error}" if vuln.error else "")
                    )
                    db.commit()

        self._stop_vuln_container(job_id, vuln_id)
        return True

    def _run_auto_pipeline(self) -> None:
        """全局漏洞列表：按严重度 → CVE 新鲜度排队，按并发设置并行 docker + poc。

        每处理完一条后重新查询列表，运行期间新发现的漏洞也会进入队列。
        并发度读取设置中的 max_concurrent_vuln_phases，与手动阶段共用信号量。
        """
        max_resumes = max(0, int(settings.auto_max_resumes))
        live_log.clear_auto_log()

        # 保留历史已完成记录，本轮继续追加
        prev = self.get_auto_summary() or {}
        completed: dict[str, dict[str, bool]] = {}
        for key, val in (prev.get("completed") or {}).items():
            if isinstance(val, dict):
                completed[str(key)] = {
                    "docker": bool(val.get("docker")),
                    "poc": bool(val.get("poc")),
                }

        # 本轮已尝试过的 vuln_id，避免 skipped/failed 被反复挑中
        attempted: set[int] = set()
        known_ids: set[int] = set()
        in_flight: dict[int, str] = {}  # vuln_id → identifier
        state_lock = threading.Lock()

        def mark(identifier: str, *, docker: bool | None = None, poc: bool | None = None) -> None:
            with state_lock:
                entry = completed.setdefault(identifier, {"docker": False, "poc": False})
                if docker is not None:
                    entry["docker"] = docker
                if poc is not None:
                    entry["poc"] = poc

        def current_label() -> str | None:
            with state_lock:
                if not in_flight:
                    return None
                return ", ".join(in_flight.values())

        def snapshot(
            *,
            running: bool,
            current: str | None = None,
            stopped: bool = False,
            stopping: bool = False,
        ) -> dict[str, Any]:
            with state_lock:
                completed_copy = {
                    k: {"docker": bool(v.get("docker")), "poc": bool(v.get("poc"))}
                    for k, v in completed.items()
                }
            return {
                "running": running,
                "stopped": stopped,
                "stopping": stopping,
                "current": current,
                "completed": completed_copy,
            }

        def persist_current() -> None:
            self._persist_auto_summary(snapshot(running=True, current=current_label()))

        summary = snapshot(running=True)
        self._persist_auto_summary(summary)

        concurrency = self._auto_concurrency()
        initial = self._list_pending_auto_vulns()
        known_ids.update(int(item["vuln_id"]) for item in initial)
        self._auto_log(
            f"全局自动模式开始：当前待处理 {len(initial)} 条，并发 {concurrency}"
            f"（严重度优先，其次 CVE 新鲜度；失败最多接续 {max_resumes} 次；"
            f"运行中新增漏洞会自动纳入）"
        )
        for i, item in enumerate(initial, start=1):
            self._auto_log(
                f"  [{i}/{len(initial)}] {item['identifier']} "
                f"severity={item['severity'] or '?'} status={item['status']} "
                f"job=#{item['job_id']}"
            )

        aborted = False
        stop_wind_down_logged = False
        # 线程池上限留余量，实际在途数由并发设置门控（设置变更可即时生效）
        with ThreadPoolExecutor(max_workers=32, thread_name_prefix="auto-vuln") as pool:
            futures: set = set()
            future_vuln: dict = {}

            def _reap_done() -> None:
                nonlocal aborted
                done = {f for f in futures if f.done()}
                for fut in done:
                    futures.discard(fut)
                    vuln_id = future_vuln.pop(fut, None)
                    with state_lock:
                        if vuln_id is not None:
                            in_flight.pop(vuln_id, None)
                    try:
                        ok = fut.result()
                    except Exception as exc:  # noqa: BLE001
                        self._auto_log(f"并行任务异常：{exc}")
                        ok = True
                    if not ok:
                        aborted = True
                if done:
                    persist_current()

            while True:
                _reap_done()

                if self._auto_stop.is_set() or aborted:
                    aborted = True
                    if futures:
                        if not stop_wind_down_logged:
                            self._auto_log("已按请求停止，等待在途任务收尾…")
                            stop_wind_down_logged = True
                        wait(futures, return_when=FIRST_COMPLETED)
                        continue
                    self._auto_log("已按请求停止，剩余漏洞未处理")
                    break

                concurrency = self._auto_concurrency()
                with state_lock:
                    exclude = set(attempted) | set(in_flight.keys())
                pending = self._list_pending_auto_vulns(exclude_ids=exclude)

                new_items = [item for item in pending if int(item["vuln_id"]) not in known_ids]
                if new_items:
                    self._auto_log(f"发现新增待处理漏洞 {len(new_items)} 条，已纳入队列")
                    for item in new_items:
                        self._auto_log(
                            f"  [新增] {item['identifier']} "
                            f"severity={item['severity'] or '?'} status={item['status']} "
                            f"job=#{item['job_id']}"
                        )
                        known_ids.add(int(item["vuln_id"]))

                if not pending and not futures:
                    break

                slots = max(0, concurrency - len(futures))
                launched = 0
                for item in pending[:slots]:
                    vuln_id = int(item["vuln_id"])
                    identifier = str(item["identifier"])
                    with state_lock:
                        if vuln_id in in_flight or vuln_id in attempted:
                            continue
                        attempted.add(vuln_id)
                        known_ids.add(vuln_id)
                        in_flight[vuln_id] = identifier
                    remaining = len(pending) - launched
                    fut = pool.submit(
                        self._process_auto_vuln,
                        item,
                        max_resumes=max_resumes,
                        mark=mark,
                        persist_current=persist_current,
                        remaining_hint=remaining,
                    )
                    futures.add(fut)
                    future_vuln[fut] = vuln_id
                    launched += 1

                if launched:
                    persist_current()

                if futures:
                    wait(futures, return_when=FIRST_COMPLETED, timeout=1.0)
                elif not pending:
                    break

        summary = snapshot(running=False, stopped=aborted, stopping=False)
        self._persist_auto_summary(summary)
        with state_lock:
            done_docker = sum(1 for v in completed.values() if v.get("docker"))
            done_poc = sum(1 for v in completed.values() if v.get("poc"))
        self._auto_log(
            ("全局自动模式已停止：" if aborted else "全局自动模式结束：")
            + f"完成 docker {done_docker}，完成 poc {done_poc}"
        )

    # stop_auto_pipeline / get_auto_summary 需要这些方法在 manager 层也可访问
    def stop_auto_pipeline(self) -> bool:
        """立即停止全局自动模式：设停止标志并杀掉当前 Codex 进程。"""
        if not self.is_auto_running() and not self._auto_stop.is_set():
            return False
        self._auto_stop.set()
        killed = codex_runner.cancel_active()
        summary = self.get_auto_summary() or {}
        summary["running"] = True
        summary["stopping"] = True
        self._persist_auto_summary(summary)
        live_log.append_auto(
            f"收到停止请求，正在中止当前任务"
            + (f"（已终止 {killed} 个 Codex 进程）" if killed else ""),
            source="system",
        )
        return True

    def get_auto_summary(self) -> dict[str, Any] | None:
        path = paths.auto_summary_path()
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        return data if isinstance(data, dict) else None
