from __future__ import annotations

import json
import threading
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import joinedload

from ...config import settings
from ...models import PhaseRun, SessionLocal, Vulnerability
from .. import custom_artifacts, paths
from ..codex_runner import codex_runner
from ..docker_service import build_target_url, docker_service
from ..lab_portable import fail_private_base_labs, private_base_errors
from ..lab_recreate import (
    LabRecreateError,
    find_lab_compose_file,
    find_lab_dockerfile,
    recreate_and_start,
)
from ..live_log import live_log
from .review import is_review_exhausted_failure
from .util import (
    is_commentary_loop_failure,
    load_json_file,
    poc_has_enten_pair,
    poc_has_real_outputs,
    vuln_auto_sort_key,
)

# 已有阶段在跑 / 等待 Reviewer：自动模式不得再抢，避免 PoC 写到一半被拖回 docker
AUTO_BUSY_STATUSES = frozenset(
    {
        "docker_building",
        "poc_running",
        "pending_review",
    }
)
# 产物已齐备但不能据此自愈成 completed（打回/失败/跳过须保持原状态）
_SKIP_POC_ARTIFACT_HEAL = frozenset(
    {
        "completed",
        "failed",
        "skipped",
        "review_rejected",
    }
)
_AUTO_ACTIVE_PHASES = frozenset({"docker", "poc", "review", "enten", "tools_builder"})


def _is_auto_active_phase(phase: str | None) -> bool:
    p = str(phase or "")
    return p in _AUTO_ACTIVE_PHASES or p.startswith("custom:")


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _has_completed_poc_artifact(vuln: Vulnerability) -> bool:
    """基于 Artifact 行做轻量 completed 自愈判定（避免旧状态占并发）。"""
    art = vuln.artifact
    if art is None:
        return False
    if str(art.reproduction_result or "").strip().lower() != "success":
        return False
    if str(art.nuclei_result or "").strip().lower() != "hit":
        return False
    report = (art.report_path or "").strip()
    poc = (art.poc_path or "").strip()
    nuclei = (art.nuclei_path or "").strip()
    if not (report and poc and nuclei):
        return False
    try:
        report_ok = Path(report).is_file() and Path(report).stat().st_size > 0
        poc_ok = Path(poc).exists()
        nuclei_ok = Path(nuclei).exists()
    except OSError:
        return False
    return bool(report_ok and poc_ok and nuclei_ok)


def docker_has_real_outputs(work: Path) -> bool:
    """docker/ 下是否已有真实产物（env / Dockerfile·compose）；不含仅 failure_reason。"""
    env = work / "env.json"
    if env.is_file() and env.stat().st_size > 0:
        return True
    return (
        find_lab_dockerfile(work) is not None or find_lab_compose_file(work) is not None
    )


def docker_lab_reusable(
    work: Path,
    *,
    image: str | None = None,
    container_name: str | None = None,
) -> bool:
    """磁盘上是否已有可直接拉起的靶场产物（无需再跑 Codex docker）。"""
    if private_base_errors(work):
        return False
    meta = load_json_file(work / "env.json") or {}
    if meta.get("accepted") is False:
        return False
    img = (image or meta.get("image") or "").strip()
    name = (container_name or meta.get("container_name") or "").strip()
    has_build = find_lab_dockerfile(work) is not None or find_lab_compose_file(work) is not None
    # accepted 靶场，或至少有镜像/构建文件可供 recreate
    if meta.get("accepted") is True and (img or name or has_build):
        return True
    if img and (name or has_build):
        return True
    return bool(has_build and name)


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
    def _reconcile_completed_snapshot(
        self, completed: dict[str, dict[str, Any]]
    ) -> tuple[dict[str, dict[str, Any]], bool]:
        """
        用数据库真实 completed 状态修正 auto summary.completed 旧快照。
        典型场景：漏洞已手动/历史流程完成，但 summary 里仍残留 poc=false。
        """
        if not completed:
            return completed, False
        changed = False
        identifiers = [str(k) for k in completed.keys() if str(k).strip()]
        with SessionLocal() as db:
            rows = (
                db.query(Vulnerability.identifier, Vulnerability.status)
                .filter(Vulnerability.identifier.in_(identifiers))
                .all()
            )
        status_by_identifier = {
            str(identifier): str(status or "")
            for identifier, status in rows
            if identifier is not None
        }
        for identifier, entry in completed.items():
            if status_by_identifier.get(str(identifier)) != "completed":
                continue
            if not entry.get("docker") or not entry.get("poc"):
                entry["docker"] = True
                entry["poc"] = True
                entry["at"] = entry.get("at") or _utc_iso()
                changed = True
        return completed, changed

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
        normalized = {
            str(key): _normalize_completed_entry(val) for key, val in completed_raw.items()
        }
        normalized, changed = self._reconcile_completed_snapshot(normalized)
        if changed:
            summary["completed"] = normalized
            self._persist_auto_summary(summary)
        entries = _completed_entries_sorted(normalized)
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
        """靶场是否在跑。PoC 常重建容器导致 DB 里 container_id 过期，故同时按 label / 名称回退。"""
        env = vuln.docker_env
        cid = env.container_id if env else None
        name = (env.container_name or "").strip() if env else ""
        ident = (vuln.identifier or "").strip() or None
        try:
            if cid and docker_service.container_status(cid) == "running":
                return True
            if name and docker_service.container_status(name) == "running":
                return True
            for c in docker_service.list_containers_for_vuln(
                identifier=ident,
                primary_container_id=cid,
            ):
                if getattr(c, "status", None) == "running":
                    return True
        except Exception:  # noqa: BLE001
            return False
        return False

    def _vuln_has_active_phase(self, db, vuln_id: int) -> str | None:
        """若仍有 docker/poc/review/enten/custom 的 running phase_run，返回 phase 名。"""
        rows = (
            db.query(PhaseRun.phase)
            .filter(
                PhaseRun.vulnerability_id == vuln_id,
                PhaseRun.status == "running",
            )
            .order_by(PhaseRun.id.desc())
            .all()
        )
        for (phase,) in rows:
            if _is_auto_active_phase(phase):
                return str(phase)
        return None

    def _missing_backfills(self, job_id: int, vuln_id: int) -> list[str]:
        """返回仍缺的补产出任务标签：'enten' / 'tools_builder' 或自定义 name。

        Tools Builder 由设置 ``tools_builder_enabled`` 统一约束（与 Reviewer 同级），
        不依赖自动模式勾选。
        """
        missing: list[str] = []
        if getattr(self, "_auto_produce_enten", False):
            if not poc_has_enten_pair(paths.exp_dir(job_id, vuln_id)):
                missing.append("enten")
        from ...models import AppSettings
        from .. import ai_tools

        with SessionLocal() as db:
            row = db.query(AppSettings).first()
            tools_on = bool(row and getattr(row, "tools_builder_enabled", False))
        if tools_on and ai_tools.needs_tools_builder(job_id, vuln_id):
            missing.append("tools_builder")
        for name in getattr(self, "_auto_custom_names", None) or []:
            tpl = custom_artifacts.get_template(str(name))
            if not tpl:
                continue
            if not custom_artifacts.custom_single_file_present_for_vuln(
                job_id, vuln_id, tpl.name, tpl.ext
            ):
                missing.append(tpl.name)
        return missing

    def _try_reuse_existing_lab(
        self,
        job_id: int,
        vuln_id: int,
        identifier: str,
    ) -> bool:
        """已有 docker 产物但容器已停时：直接 start/recreate，不跑 Codex docker。"""
        work = paths.docker_dir(job_id, vuln_id)
        with SessionLocal() as db:
            vuln = (
                db.query(Vulnerability)
                .options(joinedload(Vulnerability.docker_env))
                .filter(Vulnerability.id == vuln_id)
                .first()
            )
            if not vuln:
                return False
            env = vuln.docker_env
            image = env.image if env else None
            name = env.container_name if env else None
            if not docker_lab_reusable(work, image=image, container_name=name):
                return False

            limits = self._get_limits(db)
            max_containers = int(limits.max_containers)
            host_port = env.host_port if env else None
            container_port = env.container_port if env else None
            jdwp_host = env.jdwp_host_port if env else None
            jdwp_container = env.jdwp_container_port if env else None
            inspect_host = env.inspect_host_port if env else None
            inspect_container = env.inspect_container_port if env else None
            debugpy_host = env.debugpy_host_port if env else None
            debugpy_container = env.debugpy_container_port if env else None
            memory = (env.memory_limit if env else None) or limits.default_container_memory
            cpus = (env.cpu_limit if env else None)
            if cpus is None:
                cpus = limits.default_container_cpus
            # 脱离 session 后再做 Docker 操作
            env_id = env.id if env else None

        if not self._wait_for_container_slot(
            job_id=job_id,
            vuln_id=vuln_id,
            identifier=identifier,
            max_containers=max_containers,
            cancel_event=self._auto_stop,
        ):
            return False

        meta = load_json_file(work / "env.json") or {}

        def _port(*vals: Any) -> int | None:
            for v in vals:
                if v is None or v == "":
                    continue
                try:
                    return int(v)
                except (TypeError, ValueError):
                    continue
            return None

        try:
            result = recreate_and_start(
                job_id=job_id,
                vuln_id=vuln_id,
                identifier=identifier,
                image=(image or meta.get("image") or None),
                container_name=(name or meta.get("container_name") or None),
                host_port=_port(host_port, meta.get("host_port")),
                container_port=_port(container_port, meta.get("container_port")),
                jdwp_host_port=_port(jdwp_host, meta.get("jdwp_host_port")),
                jdwp_container_port=_port(jdwp_container, meta.get("jdwp_container_port")),
                inspect_host_port=_port(inspect_host, meta.get("inspect_host_port")),
                inspect_container_port=_port(
                    inspect_container, meta.get("inspect_container_port")
                ),
                debugpy_host_port=_port(debugpy_host, meta.get("debugpy_host_port")),
                debugpy_container_port=_port(
                    debugpy_container, meta.get("debugpy_container_port")
                ),
                memory_limit=memory,
                cpu_limit=float(cpus) if cpus is not None else None,
                force_recreate=False,
            )
        except LabRecreateError as exc:
            self._auto_log(
                f"{identifier} 复用已有靶场失败，将重跑 docker：{exc}",
                job_id=job_id,
                vuln_id=vuln_id,
                level="WARNING",
            )
            return False
        except Exception as exc:  # noqa: BLE001
            self._auto_log(
                f"{identifier} 复用已有靶场异常，将重跑 docker：{exc}",
                job_id=job_id,
                vuln_id=vuln_id,
                level="WARNING",
            )
            return False

        if result.get("status") != "running":
            self._auto_log(
                f"{identifier} 复用靶场后状态={result.get('status')}，将重跑 docker",
                job_id=job_id,
                vuln_id=vuln_id,
                level="WARNING",
            )
            return False

        with SessionLocal() as db:
            vuln = (
                db.query(Vulnerability)
                .options(joinedload(Vulnerability.docker_env))
                .filter(Vulnerability.id == vuln_id)
                .first()
            )
            if not vuln:
                return True
            env = vuln.docker_env
            if env is None and env_id is None:
                from ...models import DockerEnv

                env = DockerEnv(vulnerability_id=vuln_id)
                db.add(env)
            if env is not None:
                env.container_id = result.get("container_id") or env.container_id
                if result.get("container_name"):
                    env.container_name = result["container_name"]
                if result.get("image"):
                    env.image = result["image"]
                for field in (
                    "host_port",
                    "jdwp_host_port",
                    "inspect_host_port",
                    "debugpy_host_port",
                ):
                    if result.get(field) is not None:
                        setattr(env, field, result[field])
                target = result.get("target_url")
                if target:
                    env.target_url = target
                elif env.host_port and not env.target_url:
                    env.target_url = build_target_url(env.host_port)
                env.status = "running"
            # 勿覆盖 poc_running 等；仅在仍属 docker 前序状态时标 docker_ready
            if vuln.status in (
                "discovered",
                "queued",
                "failed",
                "skipped",
                "docker_building",
                "docker_ready",
                "review_rejected",
            ):
                vuln.status = "docker_ready"
                vuln.error = None
            db.commit()

        how = "复用已停容器" if result.get("reused_by_name") else "按产物重建容器"
        remap_note = ""
        if result.get("ports_remapped") and result.get("port_changes"):
            remap_note = f"；端口冲突已自动更换（{'; '.join(result['port_changes'])}）"
        self._auto_log(
            f"{identifier} 靶场已构建过，{how}，跳过 docker 构建{remap_note}",
            job_id=job_id,
            vuln_id=vuln_id,
        )
        return True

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

    def _phase_has_real_outputs(self, job_id: int, vuln_id: int, phase: str) -> bool:
        """失败重试前：该阶段磁盘是否已有真实产物（决定接续 vs 全新）。"""
        if phase == "docker":
            return docker_has_real_outputs(paths.docker_dir(job_id, vuln_id))
        work = paths.poc_dir(job_id, vuln_id)
        if poc_has_real_outputs(
            work,
            paths.report_path(job_id, vuln_id),
            paths.nuclei_dir(job_id, vuln_id),
        ):
            return True
        return poc_has_enten_pair(paths.exp_dir(job_id, vuln_id))

    def _latest_phase_was_commentary_loop(self, vuln_id: int, phase: str) -> bool:
        """最近一次该阶段 phase_run 是否因 commentary 死循环失败。"""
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

    def _run_phase_with_retries(
        self,
        job_id: int,
        vuln_id: int,
        phase: str,
        *,
        max_resumes: int,
        identifier: str,
        cancel_event: threading.Event | None = None,
    ) -> tuple[bool, int]:
        """
        每次尝试（含首次）：commentary 死循环 → 一律全新；
        否则按磁盘真实产物：无产出 → 接续；有产出 → 全新。
        失败最多再试 max_resumes 次；用户中断不计入失败次数。
        poc 磁盘完成度仍由 `_phase_poc` 注入 focus 提示词。
        返回 (是否成功, 总尝试次数)。
        """
        stop = cancel_event if cancel_event is not None else self._auto_stop
        with SessionLocal() as db:
            sem = self._semaphore(db)

        attempts = 0
        failure_count = 0  # 仅真实失败计入；用户中断不计入
        while True:
            if stop.is_set():
                return False, attempts
            attempts += 1
            loop_force_fresh = self._latest_phase_was_commentary_loop(vuln_id, phase)
            has_outputs = self._phase_has_real_outputs(job_id, vuln_id, phase)
            if loop_force_fresh or has_outputs:
                resume: bool | None = False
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
                    label = f"新开重试（有产出，第 {failure_count}/{max_resumes} 次）"
            else:
                resume = True
                if failure_count == 0:
                    label = "接续（无产出）"
                else:
                    label = f"接续重试（无产出，第 {failure_count}/{max_resumes} 次）"
            self._auto_log(
                f"{identifier} {phase} {label}",
                job_id=job_id,
                vuln_id=vuln_id,
            )
            with sem:
                if phase == "docker":
                    ok = self._phase_docker(
                        vuln_id, resume=resume, cancel_event=stop
                    )
                else:
                    ok = self._phase_poc(
                        vuln_id, resume=resume, cancel_event=stop
                    )
            if ok:
                return True, attempts
            if stop.is_set():
                counted = (
                    f"（已计失败 {failure_count}/{max_resumes}）"
                    if failure_count
                    else ""
                )
                self._auto_log(
                    f"{identifier} {phase} 用户中断，不计入失败次数{counted}",
                    job_id=job_id,
                    vuln_id=vuln_id,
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
                    self._auto_log(
                        f"{identifier} {phase} 审核打回已达上限，标记失败，不再重试",
                        job_id=job_id,
                        vuln_id=vuln_id,
                        level="WARNING",
                    )
                    return False, attempts

            failure_count += 1
            if failure_count > max_resumes:
                break
            loop_force_fresh = self._latest_phase_was_commentary_loop(vuln_id, phase)
            has_outputs = self._phase_has_real_outputs(job_id, vuln_id, phase)
            if loop_force_fresh:
                retry_verb = "新开重试（commentary死循环）"
            elif has_outputs:
                retry_verb = "新开重试（有产出）"
            else:
                retry_verb = "接续重试（无产出）"
            self._auto_log(
                f"{identifier} {phase} 失败，准备{retry_verb} "
                f"({failure_count}/{max_resumes})",
                job_id=job_id,
                vuln_id=vuln_id,
                level="WARNING",
            )

        return False, attempts

    def _list_pending_auto_vulns(self, *, exclude_ids: set[int] | None = None) -> list[dict[str, Any]]:
        """从全局漏洞列表动态取待处理项（非 completed / 非进行中，或 completed 缺勾选补产出）。"""
        skip = exclude_ids or set()
        sev_allow = {
            str(s).strip().lower()
            for s in (getattr(self, "_auto_severities", None) or [])
            if str(s).strip()
        }
        produce_enten = bool(getattr(self, "_auto_produce_enten", False))
        custom_names = [
            str(n).strip().lower()
            for n in (getattr(self, "_auto_custom_names", None) or [])
            if str(n).strip()
        ]
        from ...models import AppSettings

        with SessionLocal() as db:
            row = db.query(AppSettings).first()
            tools_on = bool(row and getattr(row, "tools_builder_enabled", False))
        want_backfill = produce_enten or tools_on or bool(custom_names)

        with SessionLocal() as db:
            active_phase_rows = (
                db.query(PhaseRun.vulnerability_id, PhaseRun.phase)
                .filter(
                    PhaseRun.vulnerability_id.isnot(None),
                    PhaseRun.status == "running",
                )
                .all()
            )
            active_ids = {
                int(vid)
                for vid, phase in active_phase_rows
                if _is_auto_active_phase(phase)
            }
            vulns = (
                db.query(Vulnerability)
                .options(
                    joinedload(Vulnerability.docker_env),
                    joinedload(Vulnerability.artifact),
                    joinedload(Vulnerability.job),
                )
                .filter(Vulnerability.status.notin_(tuple(AUTO_BUSY_STATUSES)))
                .all()
            )
            selected: list[tuple[Any, dict[str, Any]]] = []
            for v in vulns:
                if v.id in skip or v.id in active_ids:
                    continue
                if v.job and v.job.mode == "closed_source":
                    continue
                if v.job and v.job.mode == "benchmark":
                    continue
                if sev_allow and (v.severity or "").strip().lower() not in sev_allow:
                    continue
                status = str(v.status or "")
                # 运行中自愈：若 artifact 已满足 completed 硬条件，则先落库再按 completed 分支处理。
                # 不抬升 failed / skipped / review_rejected：打回超限或审核未过不能当成功。
                if status not in _SKIP_POC_ARTIFACT_HEAL and _has_completed_poc_artifact(
                    v
                ):
                    v.status = "completed"
                    v.error = None
                    db.commit()
                    status = "completed"
                if status == "completed":
                    if not want_backfill:
                        continue
                    missing = self._missing_backfills(v.job_id, v.id)
                    if not missing:
                        continue
                    selected.append(
                        (
                            v,
                            {
                                "vuln_id": v.id,
                                "job_id": v.job_id,
                                "identifier": v.identifier,
                                "severity": v.severity,
                                "status": status,
                                "mode": "backfill",
                                "backfill": missing,
                            },
                        )
                    )
                else:
                    selected.append(
                        (
                            v,
                            {
                                "vuln_id": v.id,
                                "job_id": v.job_id,
                                "identifier": v.identifier,
                                "severity": v.severity,
                                "status": status,
                                "mode": "core",
                                "backfill": [],
                            },
                        )
                    )
            selected.sort(key=lambda pair: vuln_auto_sort_key(pair[0]))
            return [item for _, item in selected]

    def _auto_concurrency(self) -> int:
        with SessionLocal() as db:
            return max(1, int(self._get_limits(db).max_concurrent_vuln_phases))

    def _run_backfills(
        self,
        job_id: int,
        vuln_id: int,
        identifier: str,
        *,
        backfill: list[str] | None = None,
    ) -> None:
        """按勾选补跑 Enten / 自定义；失败不降级 completed。"""
        tasks = list(backfill) if backfill is not None else self._missing_backfills(job_id, vuln_id)
        if not tasks:
            return
        # 补跑可能需要靶场：尽量复用/拉起
        with SessionLocal() as db:
            vuln = (
                db.query(Vulnerability)
                .options(
                    joinedload(Vulnerability.docker_env),
                    joinedload(Vulnerability.job),
                )
                .filter(Vulnerability.id == vuln_id)
                .first()
            )
            need_lab = bool(vuln and not (vuln.job and vuln.job.mode == "closed_source"))
            docker_ok = self._vuln_container_running(vuln) if vuln else False
        if need_lab and not docker_ok:
            docker_ok = self._try_reuse_existing_lab(job_id, vuln_id, identifier)

        with SessionLocal() as db:
            sem = self._semaphore(db)

        for task in tasks:
            if self._auto_stop.is_set():
                return
            with sem:
                if task == "enten":
                    self._auto_log(
                        f"{identifier} 补跑 Enten",
                        job_id=job_id,
                        vuln_id=vuln_id,
                    )
                    self._phase_enten(vuln_id, cancel_event=self._auto_stop)
                elif task == "tools_builder":
                    self._auto_log(
                        f"{identifier} 跑 Tools Builder",
                        job_id=job_id,
                        vuln_id=vuln_id,
                    )
                    self._phase_tools_builder(
                        vuln_id, cancel_event=self._auto_stop, force=False
                    )
                else:
                    self._auto_log(
                        f"{identifier} 补跑自定义产出 {task}",
                        job_id=job_id,
                        vuln_id=vuln_id,
                    )
                    self._phase_custom(vuln_id, task, cancel_event=self._auto_stop)

    def _process_auto_vuln(
        self,
        item: dict[str, Any],
        *,
        max_resumes: int,
        mark,
        persist_current,
        remaining_hint: int,
        release_attempt=None,
    ) -> bool:
        """处理单条漏洞（docker → poc → 可选补产出 → 关容器）。返回 False 表示因停止请求中止。"""
        vuln_id = int(item["vuln_id"])
        job_id = int(item["job_id"])
        identifier = str(item["identifier"])
        mode = str(item.get("mode") or "core")
        backfill = list(item.get("backfill") or [])

        with SessionLocal() as db:
            vuln = (
                db.query(Vulnerability)
                .options(
                    joinedload(Vulnerability.docker_env),
                    joinedload(Vulnerability.artifact),
                    joinedload(Vulnerability.job),
                )
                .filter(Vulnerability.id == vuln_id)
                .first()
            )
            if not vuln:
                return True
            status = str(vuln.status or "")
            if status in AUTO_BUSY_STATUSES:
                self._auto_log(
                    f"跳过进行中 {identifier}（status={status}，不抢跑）",
                    job_id=job_id,
                    vuln_id=vuln_id,
                )
                if release_attempt is not None:
                    release_attempt(vuln_id)
                return True
            active_phase = self._vuln_has_active_phase(db, vuln_id)
            if active_phase:
                self._auto_log(
                    f"跳过进行中 {identifier}（phase_run {active_phase} 仍在 running）",
                    job_id=job_id,
                    vuln_id=vuln_id,
                )
                if release_attempt is not None:
                    release_attempt(vuln_id)
                return True

            if mode == "backfill" or status == "completed":
                missing = backfill or self._missing_backfills(job_id, vuln_id)
                if not missing:
                    mark(identifier, docker=True, poc=True)
                    persist_current()
                    self._auto_log(
                        f"跳过已完成 {identifier}（无待补产出）",
                        job_id=job_id,
                        vuln_id=vuln_id,
                        level="DEBUG",
                    )
                    return True
                self._auto_log(
                    f"补产出 {identifier}（{', '.join(missing)}；剩余约 {remaining_hint}）",
                    job_id=job_id,
                    vuln_id=vuln_id,
                )
                self._run_backfills(job_id, vuln_id, identifier, backfill=missing)
                mark(identifier, docker=True, poc=True)
                persist_current()
                self._stop_vuln_container(job_id, vuln_id)
                return True

            docker_ok = self._vuln_container_running(vuln)
            if docker_ok and private_base_errors(paths.docker_dir(job_id, vuln_id)):
                docker_ok = False
                self._auto_log(
                    f"{identifier} 靶场 FROM 本机 autopoc 镜像，忽略已运行容器，将重跑 docker",
                    job_id=job_id,
                    vuln_id=vuln_id,
                    level="WARNING",
                )

        self._auto_log(
            f"处理 {identifier}（剩余待处理约 {remaining_hint}）",
            job_id=job_id,
            vuln_id=vuln_id,
        )

        if docker_ok:
            self._auto_log(
                f"{identifier} 靶场已就绪，跳过 docker 构建",
                job_id=job_id,
                vuln_id=vuln_id,
            )
            mark(identifier, docker=True)
            persist_current()
        else:
            docker_ok = self._try_reuse_existing_lab(job_id, vuln_id, identifier)
            if docker_ok:
                mark(identifier, docker=True)
                persist_current()
            else:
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
                                f"自动模式：docker 失败，已重试 {max_resumes} 次后跳过"
                                + (f"；原错误：{vuln.error}" if vuln.error else "")
                            )
                            db.commit()
                    self._stop_vuln_container(job_id, vuln_id)
                    return True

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
            # 核心完成后若勾选补产出，立即补跑
            missing = self._missing_backfills(job_id, vuln_id)
            if missing and not self._auto_stop.is_set():
                self._run_backfills(job_id, vuln_id, identifier, backfill=missing)
        else:
            with SessionLocal() as db:
                vuln = db.get(Vulnerability, vuln_id)
                if vuln:
                    if is_review_exhausted_failure(vuln.status, vuln.error):
                        # 审核打回超限已标 failed，保持终态，勿改成 skipped
                        pass
                    else:
                        vuln.status = "skipped"
                        vuln.error = (
                            f"自动模式：poc 失败，已重试 {max_resumes} 次后跳过"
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
        produce_enten = bool(getattr(self, "_auto_produce_enten", False))
        custom_names = list(getattr(self, "_auto_custom_names", None) or [])
        from ...models import AppSettings

        with SessionLocal() as db:
            row = db.query(AppSettings).first()
            tools_on = bool(row and getattr(row, "tools_builder_enabled", False))
        extra_bits = []
        if produce_enten:
            extra_bits.append("Enten")
        if tools_on:
            extra_bits.append("Tools")
        if custom_names:
            extra_bits.append("自定义:" + ",".join(custom_names))
        extra_label = f"；补产出：{'、'.join(extra_bits)}" if extra_bits else ""
        live_log.append_auto(
            f"自动模式启动（严重度：{'、'.join(severities)}{extra_label}）",
            source="system",
        )
        with SessionLocal() as db:
            demoted = fail_private_base_labs(db)
        if demoted:
            ids = "、".join(
                str(row.get("identifier") or row.get("vuln_id")) for row in demoted[:20]
            )
            more = f" 等 {len(demoted)} 条" if len(demoted) > 20 else f"（{len(demoted)} 条）"
            live_log.append_auto(
                f"检测到 Dockerfile FROM 本机 autopoc 镜像，已标 docker 失败并将重搭：{ids}{more}",
                source="system",
                level="WARNING",
            )
        prev = self.get_auto_summary() or {}
        completed: dict[str, dict[str, Any]] = {}
        for key, val in (prev.get("completed") or {}).items():
            if isinstance(val, dict):
                completed[str(key)] = _normalize_completed_entry(val)
        completed, completed_changed = self._reconcile_completed_snapshot(completed)
        if completed_changed:
            prev["completed"] = completed
            self._persist_auto_summary(prev)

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
            tools_on = False
            with SessionLocal() as db:
                from ...models import AppSettings

                row = db.query(AppSettings).first()
                if row is not None:
                    cohort = (
                        str(getattr(row, "metrics_cohort", None) or "baseline").strip()
                        or "baseline"
                    )
                    tools_on = bool(getattr(row, "tools_builder_enabled", False))
            return {
                "running": running,
                "stopped": stopped,
                "stopping": stopping,
                "current": current,
                "severities": list(severities),
                "produce_enten": bool(getattr(self, "_auto_produce_enten", False)),
                "tools_builder_enabled": tools_on,
                "custom_names": list(getattr(self, "_auto_custom_names", None) or []),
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
            f"失败最多重试 {max_resumes} 次"
            f"（无产出接续 / 有产出全新；commentary 死循环一律全新；用户中断不计入）；"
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

                def release_attempt(vid: int) -> None:
                    """进行中跳过时释放 attempted，待状态空闲后本轮可再纳入。"""
                    with state_lock:
                        attempted.discard(int(vid))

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
                        release_attempt=release_attempt,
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
