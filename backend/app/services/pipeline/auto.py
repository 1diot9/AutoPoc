from __future__ import annotations

import json
import threading
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import joinedload

from ...config import settings
from ...models import SessionLocal, Vulnerability
from .. import paths
from ..codex_runner import codex_runner
from ..docker_service import docker_service
from ..live_log import live_log
from .util import vuln_auto_sort_key


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalize_completed_entry(val: Any) -> dict[str, Any]:
    if not isinstance(val, dict):
        return {"docker": False, "poc": False, "at": None}
    at = val.get("at")
    return {
        "docker": bool(val.get("docker")),
        "poc": bool(val.get("poc")),
        "at": str(at) if at else None,
    }


def _completed_entries_sorted(completed: dict[str, Any]) -> list[dict[str, Any]]:
    """按完成时间倒序；无 at 的旧记录按插入顺序（后写入视为更新）。"""
    entries: list[dict[str, Any]] = []
    for order, (identifier, raw) in enumerate(completed.items()):
        entry = _normalize_completed_entry(raw)
        entries.append(
            {
                "identifier": str(identifier),
                "docker": entry["docker"],
                "poc": entry["poc"],
                "at": entry["at"],
                "_order": order,
            }
        )

    def sort_key(e: dict[str, Any]) -> tuple:
        if e["at"]:
            return (1, str(e["at"]), e["_order"])
        return (0, "", e["_order"])

    entries.sort(key=sort_key, reverse=True)
    for e in entries:
        e.pop("_order", None)
    return entries


class AutoMixin:
    def _persist_auto_summary(self, summary: dict[str, Any]) -> None:
        text = json.dumps(summary, ensure_ascii=False, indent=2)
        try:
            paths.auto_summary_path().write_text(text, encoding="utf-8")
        except OSError:
            pass

    def list_auto_completed(
        self, *, offset: int = 0, limit: int = 10
    ) -> dict[str, Any]:
        """分页返回自动模式完成记录（最新在前）。"""
        offset = max(0, int(offset))
        limit = max(1, min(100, int(limit)))
        summary = self.get_auto_summary() or {}
        completed_raw = summary.get("completed") or {}
        if not isinstance(completed_raw, dict):
            completed_raw = {}
        entries = _completed_entries_sorted(completed_raw)
        # 旧记录无 at 时，用漏洞 updated_at 回填展示（不写回文件）
        missing = [e["identifier"] for e in entries if not e.get("at")]
        if missing:
            with SessionLocal() as db:
                rows = (
                    db.query(Vulnerability.identifier, Vulnerability.updated_at)
                    .filter(Vulnerability.identifier.in_(missing))
                    .all()
                )
                by_id = {
                    ident: (ts.isoformat() if ts is not None else None)
                    for ident, ts in rows
                }
            for e in entries:
                if not e.get("at"):
                    e["at"] = by_id.get(e["identifier"])
        docker_done = sum(1 for e in entries if e.get("docker"))
        poc_done = sum(1 for e in entries if e.get("poc"))
        return {
            "total": len(entries),
            "offset": offset,
            "limit": limit,
            "docker_done": docker_done,
            "poc_done": poc_done,
            "items": entries[offset : offset + limit],
        }

    def _auto_log(
        self,
        message: str,
        *,
        job_id: int | None = None,
        vuln_id: int | None = None,
        level: str = "INFO",
    ) -> None:
        live_log.append_auto(message, source="pipeline", level=level)
        if job_id is not None and vuln_id is not None:
            live_log.append_vuln(job_id, vuln_id, message, source="pipeline", level=level)
        elif job_id is not None:
            live_log.append(job_id, message, source="pipeline", level=level)

    def _vuln_container_running(self, vuln: Vulnerability) -> bool:
        env = vuln.docker_env
        if not env or not env.container_id:
            return False
        try:
            return docker_service.container_status(env.container_id) == "running"
        except Exception:  # noqa: BLE001
            return False

    def _stop_vuln_container(self, job_id: int, vuln_id: int) -> dict[str, Any] | None:
        """自动模式完成后关闭该漏洞全部相关容器（主服务 + DB 等附属），释放槽位。"""
        with SessionLocal() as db:
            vuln = (
                db.query(Vulnerability)
                .options(joinedload(Vulnerability.docker_env))
                .filter(Vulnerability.id == vuln_id)
                .first()
            )
            if not vuln:
                return None
            env = vuln.docker_env
            cid = env.container_id if env else None
            name = env.container_name if env else None
            ident = vuln.identifier
            if not cid and not ident:
                return None
            try:
                results = docker_service.stop_for_vuln(
                    identifier=ident,
                    primary_container_id=cid,
                )
                if not results:
                    return None
                if env and cid:
                    env.status = docker_service.container_status(cid)
                    db.commit()

                stopped = [
                    r for r in results if r.get("status") not in ("error", "skipped")
                ]
                errors = [r for r in results if r.get("error")]
                names = ", ".join(
                    (r.get("name") or (r.get("id") or "")[:12]) for r in stopped
                ) or (name or (cid or "")[:12] or ident)
                self._auto_log(
                    f"已停止 {len(stopped)} 个相关容器（{ident}）：{names}",
                    job_id=job_id,
                    vuln_id=vuln_id,
                )
                if errors:
                    detail = "; ".join(
                        f"{r.get('name') or (r.get('id') or '')[:12]}: {r.get('error')}"
                        for r in errors
                    )
                    self._auto_log(
                        f"部分容器停止失败 {ident}: {detail}",
                        job_id=job_id,
                        vuln_id=vuln_id,
                        level="WARNING",
                    )
                primary_status = None
                for r in results:
                    rid = str(r.get("id") or "")
                    if cid and (
                        rid == cid
                        or rid.startswith(cid)
                        or cid.startswith(rid[:12])
                    ):
                        primary_status = r.get("status")
                        break
                # 停靶场后轻量回收悬空镜像（完整 unused/构建缓存交给定时与手动）
                try:
                    from ..image_cleaner import normalize_mode, run_cleanup
                    from ...models import AppSettings

                    row = db.query(AppSettings).first()
                    mode = normalize_mode(
                        getattr(row, "docker_image_prune_mode", None) if row else None
                    )
                    if mode != "off":
                        prune = run_cleanup(
                            mode="dangling",
                            prune_build_cache=False,
                            remove_stopped=False,
                        )
                        if prune.get("images_deleted"):
                            self._auto_log(
                                (
                                    f"镜像清理：删除 {prune.get('images_deleted', 0)} 个悬空镜像"
                                    f" · 释放 {prune.get('freed_mb', 0)} MB"
                                ),
                                job_id=job_id,
                                vuln_id=vuln_id,
                            )
                except Exception as prune_exc:  # noqa: BLE001
                    self._auto_log(
                        f"镜像清理跳过：{prune_exc}",
                        job_id=job_id,
                        vuln_id=vuln_id,
                        level="WARNING",
                    )
                return {
                    "vuln_id": vuln_id,
                    "identifier": ident,
                    "container_id": cid,
                    "container_name": name,
                    "status": primary_status or (stopped[0].get("status") if stopped else "stopped"),
                    "stopped": stopped,
                    "errors": errors or None,
                }
            except Exception as exc:  # noqa: BLE001
                self._auto_log(
                    f"停止容器失败 {ident}: {exc}",
                    job_id=job_id,
                    vuln_id=vuln_id,
                    level="ERROR",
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
        docker：首次自动接续（有 session 则续），失败后最多强制接续 max_resumes 次。
        poc：始终新开 session（避免接续死循环）；失败后最多新开重试 max_resumes 次；
        磁盘完成度仍由 `_phase_poc` 注入 focus 提示词。
        返回 (是否成功, 总尝试次数)。
        """
        with SessionLocal() as db:
            sem = self._semaphore(db)

        attempts = 0
        for resume_idx in range(0, 1 + max_resumes):
            if self._auto_stop.is_set():
                return False, attempts
            attempts += 1
            if phase == "poc":
                # 始终新开，不接续旧 session
                resume: bool | None = False
                if resume_idx == 0:
                    label = "新开"
                else:
                    label = f"新开重试（第 {resume_idx}/{max_resumes} 次）"
            else:
                resume = True if resume_idx > 0 else None
                label = "接续" if resume else "首次"
            self._auto_log(
                f"{identifier} {phase} {label}",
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
            retry_verb = "新开重试" if phase == "poc" else "接续"
            self._auto_log(
                f"{identifier} {phase} 失败，准备{retry_verb} "
                f"({resume_idx + 1}/{max_resumes})",
                job_id=job_id,
                vuln_id=vuln_id,
                level="WARNING",
            )

        return False, attempts

    def _list_pending_auto_vulns(self, *, exclude_ids: set[int] | None = None) -> list[dict[str, Any]]:
        """从全局漏洞列表动态取待处理项（非 completed，且未在本轮尝试过）。"""
        skip = exclude_ids or set()
        sev_allow = {
            str(s).strip().lower()
            for s in (getattr(self, "_auto_severities", None) or [])
            if str(s).strip()
        }
        with SessionLocal() as db:
            vulns = (
                db.query(Vulnerability)
                .options(
                    joinedload(Vulnerability.docker_env),
                    joinedload(Vulnerability.artifact),
                    joinedload(Vulnerability.job),
                )
                .filter(Vulnerability.status != "completed")
                .all()
            )
            pending = [
                v
                for v in vulns
                if v.id not in skip
                and not (v.job and v.job.mode == "closed_source")
                and (not sev_allow or (v.severity or "").strip().lower() in sev_allow)
            ]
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
                self._auto_log(
                    f"跳过已完成 {identifier}", job_id=job_id, vuln_id=vuln_id, level="DEBUG"
                )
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
                        f"自动模式：poc 失败，已新开重试 {max_resumes} 次后跳过"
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

        severities = [
            str(s).strip().lower()
            for s in (getattr(self, "_auto_severities", None) or ["critical", "high", "medium"])
            if str(s).strip()
        ]
        if not severities:
            severities = ["critical", "high", "medium"]
        self._auto_severities = severities

        # 保留历史已完成记录，本轮继续追加
        prev = self.get_auto_summary() or {}
        completed: dict[str, dict[str, Any]] = {}
        for key, val in (prev.get("completed") or {}).items():
            if isinstance(val, dict):
                completed[str(key)] = _normalize_completed_entry(val)

        # 本轮已尝试过的 vuln_id，避免 skipped/failed 被反复挑中
        attempted: set[int] = set()
        known_ids: set[int] = set()
        in_flight: dict[int, str] = {}  # vuln_id → identifier
        state_lock = threading.Lock()

        def mark(identifier: str, *, docker: bool | None = None, poc: bool | None = None) -> None:
            with state_lock:
                entry = completed.setdefault(
                    identifier, {"docker": False, "poc": False, "at": None}
                )
                if docker is not None:
                    entry["docker"] = docker
                if poc is not None:
                    entry["poc"] = poc
                entry["at"] = _utc_iso()
                # 移动到 dict 末尾，保证无 at 时的插入顺序也反映最近更新
                completed[identifier] = completed.pop(identifier)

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
                    k: {
                        "docker": bool(v.get("docker")),
                        "poc": bool(v.get("poc")),
                        **({"at": v["at"]} if v.get("at") else {}),
                    }
                    for k, v in completed.items()
                }
            cohort = "baseline"
            with SessionLocal() as db:
                from ...models import AppSettings

                row = db.query(AppSettings).first()
                if row is not None:
                    cohort = (
                        str(getattr(row, "metrics_cohort", None) or "baseline").strip()
                        or "baseline"
                    )
            return {
                "running": running,
                "stopped": stopped,
                "stopping": stopping,
                "current": current,
                "severities": list(severities),
                "cohort": cohort,
                "completed": completed_copy,
            }
        def persist_current() -> None:
            self._persist_auto_summary(snapshot(running=True, current=current_label()))

        summary = snapshot(running=True)
        self._persist_auto_summary(summary)

        concurrency = self._auto_concurrency()
        initial = self._list_pending_auto_vulns()
        known_ids.update(int(item["vuln_id"]) for item in initial)
        sev_label = "、".join(severities)
        self._auto_log(
            f"全局自动模式开始：当前待处理 {len(initial)} 条，并发 {concurrency}"
            f"（严重度：{sev_label}；严重度优先，其次 CVE 新鲜度；"
            f"docker 失败最多接续 {max_resumes} 次，"
            f"poc 失败最多新开重试 {max_resumes} 次；"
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
                        self._auto_log(f"并行任务异常：{exc}", level="ERROR")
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
                            self._auto_log(
                                "已按请求停止，等待在途任务收尾…", level="WARNING"
                            )
                            stop_wind_down_logged = True
                        wait(futures, return_when=FIRST_COMPLETED)
                        continue
                    self._auto_log("已按请求停止，剩余漏洞未处理", level="WARNING")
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
            level="WARNING",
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
