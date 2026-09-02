from __future__ import annotations

import json
import threading
import time
from typing import Any

from sqlalchemy.orm import joinedload

from ...config import settings
from ...models import AppSettings, DockerEnv, PhaseRun, SessionLocal, Vulnerability
from .. import paths
from ..codex_mcp import mcp_allowlist_for, persist_runtime
from ..codex_runner import CodexResult, codex_runner, load_prompt
from .. import docker_memory
from ..docker_observer import DockerObserverConfig
from ..docker_service import build_target_url, docker_service
from ..lab_portable import (
    assess_lab_portability,
    persist_portable_report,
    write_portability_failure_reason,
)
from ..lab_recreate import ensure_lab_dockerfile, find_lab_dockerfile
from ..live_log import live_log
from ..llm_settings import resolve_role_llm_from_db
from ..metrics import record_vuln_outcome
from .util import (
    commentary_loop_error_text,
    ensure_failure_reason,
    first_json_from_result,
    format_failure_reason_context,
    format_resume_instruction,
    lab_container_naming,
    load_json_file,
    load_poc_result_meta,
    phase_exit_code,
    poc_is_completed,
    upsert_artifact_from_disk,
)

_CONTAINER_SLOT_POLL_SECONDS = 60


class DockerMixin:
    def _wait_for_container_slot(
        self,
        *,
        job_id: int,
        vuln_id: int,
        identifier: str,
        max_containers: int,
        cancel_event: threading.Event | None = None,
    ) -> bool:
        """Block until running autopoc containers < max_containers. False if cancelled."""
        logged_wait = False
        while True:
            if cancel_event is not None and cancel_event.is_set():
                return False
            running, _ = docker_service.count_running()
            if running < max_containers:
                if logged_wait:
                    live_log.append_vuln(
                        job_id,
                        vuln_id,
                        f"容器配额已释放（运行中 {running}/{max_containers}），继续 docker",
                        source="pipeline",
                        level="INFO",
                    )
                return True
            if not logged_wait:
                live_log.append_vuln(
                    job_id,
                    vuln_id,
                    f"容器配额不足（运行中 {running}/{max_containers}），"
                    f"等待释放后重试（每 {_CONTAINER_SLOT_POLL_SECONDS}s 轮询）"
                    f" — {identifier}",
                    source="pipeline",
                    level="WARNING",
                )
                logged_wait = True
            else:
                live_log.append_vuln(
                    job_id,
                    vuln_id,
                    f"仍在等待容器配额（运行中 {running}/{max_containers}）",
                    source="pipeline",
                    level="INFO",
                )
            deadline = time.time() + _CONTAINER_SLOT_POLL_SECONDS
            while time.time() < deadline:
                if cancel_event is not None and cancel_event.is_set():
                    return False
                time.sleep(1.0)

    def _phase_docker(
        self,
        vuln_id: int,
        resume: bool | None = None,
        cancel_event: threading.Event | None = None,
        instruction: str | None = None,
    ) -> bool:
        with SessionLocal() as db:
            vuln = (
                db.query(Vulnerability)
                .options(
                    joinedload(Vulnerability.job),
                    joinedload(Vulnerability.phase_runs),
                )
                .filter(Vulnerability.id == vuln_id)
                .first()
            )
            if not vuln:
                return False
            limits = self._get_limits(db)
            max_containers = int(limits.max_containers)
            job_id = int(vuln.job_id)
            identifier = str(vuln.identifier)
            memory = limits.default_container_memory
            cpus = limits.default_container_cpus
            component = vuln.component or (vuln.job.component if vuln.job else None)
            prior_session = self.find_docker_session(
                job_id=job_id,
                vuln_id=vuln.id,
                phase_runs=list(vuln.phase_runs or []),
            )
            use_resume = bool(prior_session) if resume is None else bool(resume)
            session_id = prior_session if use_resume else None
            if resume is True and not session_id:
                live_log.append_vuln(
                    job_id,
                    vuln.id,
                    "请求接续但无可用 Codex session，改为全新构建",
                    source="pipeline",
                    level="WARNING",
                )
                use_resume = False
            vuln_snapshot = {
                "id": vuln.id,
                "identifier": identifier,
                "title": vuln.title,
                "summary": vuln.summary,
                "vuln_type": vuln.vuln_type,
                "severity": vuln.severity,
                "source_url": vuln.source_url,
                "affected_versions": vuln.affected_versions,
                "component": component,
            }

        if not self._wait_for_container_slot(
            job_id=job_id,
            vuln_id=vuln_id,
            identifier=identifier,
            max_containers=max_containers,
            cancel_event=cancel_event,
        ):
            with SessionLocal() as db:
                vuln = db.get(Vulnerability, vuln_id)
                if vuln:
                    vuln.status = "failed"
                    vuln.error = "已取消（自动模式停止）"
                    db.commit()
            return False

        with SessionLocal() as db:
            vuln = (
                db.query(Vulnerability)
                .options(
                    joinedload(Vulnerability.job),
                    joinedload(Vulnerability.phase_runs),
                    joinedload(Vulnerability.docker_env),
                )
                .filter(Vulnerability.id == vuln_id)
                .first()
            )
            if not vuln:
                return False

            self._close_stale_phase_runs(db, vuln, "docker", prior_session)

            vuln.status = "docker_building"
            vuln.error = None
            db.commit()
            mode_label = "接续" if use_resume and session_id else "全新"
            live_log.append_vuln(
                job_id,
                vuln.id,
                f"开始 docker 阶段（{mode_label}）"
                + (f" session={session_id}" if session_id else ""),
                source="pipeline",
                level="INFO",
            )

            work = paths.docker_dir(job_id, vuln.id)
            tmp = paths.tmp_dir(job_id, vuln.id)
            log = paths.phase_log_path(work, "docker", 0)
            run = self._create_phase_run(
                db,
                phase="docker",
                job_id=job_id,
                vulnerability_id=vuln.id,
                log_path=log,
            )
            log = paths.phase_log_path(work, "docker", run.id)
            run.log_path = str(log)
            if session_id:
                run.codex_session = session_id
            db.commit()
            run_id = run.id

            naming = lab_container_naming(identifier, vuln.id)
            (work / "vuln.json").write_text(
                json.dumps(
                    {**vuln_snapshot, "naming": naming},
                    indent=2,
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            (work / "limits.json").write_text(
                json.dumps(
                    {
                        "memory": memory,
                        "cpus": cpus,
                        "max_containers": max_containers,
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            failure_ctx = format_failure_reason_context(work)
            memory_ctx = ""
            memory_write_ctx = ""
            component_label = vuln.component or (
                vuln.job.component if vuln.job else None
            )
            had_prior_fail = False
            with SessionLocal() as mdb:
                limits_row = mdb.query(AppSettings).first()
                from ..benchmark_context import effective_docker_memory_enabled

                db_mem = (
                    None
                    if limits_row is None
                    else bool(getattr(limits_row, "docker_memory_enabled", True))
                )
                mem_on = effective_docker_memory_enabled(db_mem)
                had_prior_fail = docker_memory.had_prior_docker_failure(
                    work, vuln_id=vuln.id, db=mdb
                )
            if mem_on:
                docker_memory.link_component_memory(work, component_label)
                memory_ctx = docker_memory.format_memory_catalog_context(
                    component_label, work=work
                )
                doc_names = docker_memory.list_docs(component_label)
                live_log.append_vuln(
                    job_id,
                    vuln.id,
                    f"注入 docker memory 目录（component={component_label or '?'}，"
                    f"文档 {len(doc_names)} 篇，仅文件名）",
                    source="pipeline",
                    level="INFO",
                )
                if had_prior_fail:
                    memory_write_ctx = docker_memory.format_memory_write_instruction(
                        component_label
                    )
                    live_log.append_vuln(
                        job_id,
                        vuln.id,
                        "检测到曾失败记录：成功收尾时将要求写入/更新组件记忆文档",
                        source="pipeline",
                        level="INFO",
                    )
            user_dir = format_resume_instruction(instruction)
            instr_note = ""
            if (instruction or "").strip():
                instr_note = f"（用户指令：{(instruction or '').strip()[:200]}）"
            if use_resume and session_id:
                prompt = (
                    load_prompt("docker_resume.md")
                    + "\n\n## Context files\nRead `vuln.json` and `limits.json` if needed."
                    + f"\nScratch/temp files → `{tmp}` (relative `../tmp/` from this cwd).\n"
                    + failure_ctx
                    + memory_ctx
                    + memory_write_ctx
                    + user_dir
                )
                live_log.append_vuln(
                    job_id,
                    vuln.id,
                    f"接续 Codex Docker session={session_id}{instr_note}",
                    source="codex",
                    level="INFO",
                )
            else:
                prompt = (
                    load_prompt("docker.md")
                    + "\n\n## Context files\nRead `vuln.json` and `limits.json` "
                    "(JSON already on disk; do not expect them inline)."
                    + f"\nScratch/temp files → `{tmp}` (relative `../tmp/` from this cwd).\n"
                    + failure_ctx
                    + memory_ctx
                    + memory_write_ctx
                    + user_dir
                )
                live_log.append_vuln(
                    job_id,
                    vuln.id,
                    f"启动 Codex 构建 Docker{instr_note}",
                    source="codex",
                    level="INFO",
                )

            conclude_prompt = load_prompt("docker_conclude.md") + "\n"
            if memory_write_ctx:
                conclude_prompt += memory_write_ctx
            env_file = work / "env.json"
            observer_cfg = DockerObserverConfig(
                enabled=True,
                max_interrupts=3,
                work_dir=work,
            )

            def persist_session(sid: str) -> None:
                with SessionLocal() as sdb:
                    prow = sdb.get(PhaseRun, run_id)
                    if prow and not prow.codex_session:
                        prow.codex_session = sid
                        sdb.commit()

            def needs_conclude(r: CodexResult) -> bool:
                if getattr(r, "loop_aborted", False):
                    return True
                meta = load_json_file(env_file)
                if meta and (meta.get("container_id") or meta.get("accepted") is False):
                    return False
                return bool(r.session_id) and (
                    r.timed_out or r.returncode != 0 or meta is None
                )

            result = codex_runner.run(
                prompt,
                cwd=work,
                timeout=settings.codex_timeout_docker,
                log_path=log,
                session_id=session_id if use_resume else None,
                job_id=job_id,
                vuln_id=vuln.id,
                stream_label=f"docker:{identifier}",
                on_session=persist_session,
                conclude_prompt=conclude_prompt,
                conclude_timeout=settings.codex_timeout_conclude,
                needs_conclude=needs_conclude,
                cancel_event=cancel_event,
                observer=observer_cfg,
                llm=resolve_role_llm_from_db("worker"),
                mcp_allowlist=mcp_allowlist_for(phase="docker"),
            )

            if result.cancelled or (cancel_event is not None and cancel_event.is_set()):
                vuln.status = "failed"
                vuln.error = "已取消（自动模式停止）"
                self._finish_phase_run(
                    db,
                    run,
                    status="cancelled",
                    exit_code=result.returncode,
                    session_id=result.session_id or session_id,
                    error=vuln.error,
                    **self._tokens_from_result(result),
                )
                db.commit()
                return False

            env_meta: dict[str, Any] = load_json_file(env_file) or {}
            if not env_meta:
                env_meta = first_json_from_result(result, "container_id", "image", "accepted")

            docker_env = vuln.docker_env
            if docker_env is None:
                docker_env = DockerEnv(vulnerability_id=vuln.id)
                db.add(docker_env)

            docker_env.image = env_meta.get("image")
            docker_env.container_id = env_meta.get("container_id")
            docker_env.container_name = env_meta.get("container_name")
            docker_env.host_port = env_meta.get("host_port")
            docker_env.container_port = env_meta.get("container_port")
            docker_env.jdwp_host_port = env_meta.get("jdwp_host_port")
            docker_env.jdwp_container_port = env_meta.get("jdwp_container_port")
            docker_env.inspect_host_port = env_meta.get("inspect_host_port")
            docker_env.inspect_container_port = env_meta.get("inspect_container_port")
            docker_env.debugpy_host_port = env_meta.get("debugpy_host_port")
            docker_env.debugpy_container_port = env_meta.get("debugpy_container_port")
            docker_env.xdebug_client_port = env_meta.get("xdebug_client_port")
            docker_env.runtime = persist_runtime(env_meta.get("runtime"))
            docker_env.target_url = env_meta.get("target_url") or build_target_url(
                docker_env.host_port
            )
            docker_env.memory_limit = memory
            docker_env.cpu_limit = cpus
            docker_env.compose_or_run_notes = env_meta.get("notes")
            had_dockerfile = find_lab_dockerfile(work)
            dockerfile = ensure_lab_dockerfile(
                work, env_meta.get("image") or docker_env.image
            )
            if dockerfile is not None and had_dockerfile is None:
                live_log.append_vuln(
                    job_id,
                    vuln.id,
                    f"已补写 {dockerfile.name}（公开镜像 FROM stub）",
                    source="pipeline",
                    level="INFO",
                )
            portable = assess_lab_portability(work)
            env_meta = persist_portable_report(work, portable)
            if portable.errors:
                live_log.append_vuln(
                    job_id,
                    vuln.id,
                    "靶场配方不可迁移：" + "；".join(portable.errors),
                    source="pipeline",
                    level="WARNING",
                )
            if docker_env.container_id:
                docker_env.status = docker_service.container_status(docker_env.container_id)
            else:
                docker_env.status = env_meta.get("status") or "absent"

            final_session = result.session_id or session_id
            accepted = bool(env_meta.get("accepted", bool(docker_env.container_id)))
            if accepted and docker_env.status == "running":
                # 仅「曾失败 → 最终成功」时沉淀组件记忆（先写再清 failure_reason）
                self._ingest_docker_memory(
                    work,
                    vuln=vuln,
                    runtime=docker_env.runtime,
                    success=True,
                    had_prior_failure=had_prior_fail,
                    phase_started_at=run.started_at,
                )
                # docker 成功：本阶段失败原因已过时；vuln completed 时还会清 poc 侧
                if paths.clear_failure_reason(work):
                    live_log.append_vuln(
                        job_id,
                        vuln.id,
                        "已删除 docker/failure_reason.md（靶场就绪）",
                        source="pipeline",
                        level="INFO",
                    )
                # 重跑 docker 时：若磁盘上已有完整 poc 产物，恢复 completed，勿降为 docker_ready
                poc_work = paths.poc_dir(job_id, vuln.id)
                report = paths.report_path(job_id, vuln.id)
                nuclei = paths.nuclei_dir(job_id, vuln.id)
                exp = paths.exp_dir(job_id, vuln.id)
                result_meta = load_poc_result_meta(poc_work)
                if poc_is_completed(poc_work, report, nuclei, exp, result_meta):
                    # 磁盘已齐但 Artifact 行可能缺失（如 poc 被取消后未收尾），须同步否则详情页 404
                    upsert_artifact_from_disk(
                        vuln,
                        work=poc_work,
                        report=report,
                        nuclei=nuclei,
                        exp=exp,
                        result_meta=result_meta,
                    )
                    vuln.status = "completed"
                    vuln.error = None
                    removed = paths.clear_vuln_failure_reasons(job_id, vuln.id)
                    if removed:
                        live_log.append_vuln(
                            job_id,
                            vuln.id,
                            f"已删除失败原因文档：{', '.join(removed)}（completed）",
                            source="pipeline",
                            level="INFO",
                        )
                    live_log.append_vuln(
                        job_id,
                        vuln.id,
                        "靶场就绪且 poc 产物已齐，状态恢复为 completed",
                        source="pipeline",
                        level="INFO",
                    )
                else:
                    vuln.status = "docker_ready"
                self._finish_phase_run(
                    db,
                    run,
                    status="succeeded",
                    exit_code=result.returncode,
                    session_id=final_session,
                    **self._tokens_from_result(result),
                )
                record_vuln_outcome(
                    db,
                    vuln,
                    event="docker_ready",
                    cohort=self._docker_cohort(db),
                )
                db.commit()
                return True

            vuln.status = "failed"
            vuln.error = env_meta.get("notes") or f"docker phase failed (exit {result.returncode})"
            if result.loop_aborted:
                vuln.error = commentary_loop_error_text(result, base=vuln.error)
            if portable.errors:
                write_portability_failure_reason(work, portable.errors)
            else:
                ensure_failure_reason(
                    work,
                    phase="docker",
                    summary=vuln.error,
                    extra=result.stderr_tail() or None,
                )
            self._finish_phase_run(
                db,
                run,
                status="failed",
                exit_code=phase_exit_code(result),
                session_id=final_session,
                error=vuln.error,
                **self._tokens_from_result(result),
            )
            record_vuln_outcome(
                db,
                vuln,
                event="docker_failed",
                cohort=self._docker_cohort(db),
            )
            db.commit()
            return False

    def _docker_cohort(self, db) -> str:
        row = db.query(AppSettings).first()
        if row is None:
            return "baseline"
        return str(getattr(row, "metrics_cohort", None) or "baseline").strip() or "baseline"

    def _ingest_docker_memory(
        self,
        work,
        *,
        vuln: Vulnerability,
        runtime: str | None,
        success: bool,
        had_prior_failure: bool = False,
        phase_started_at=None,
    ) -> None:
        """仅在成功且曾失败时写入/确认组件 Markdown 记忆。"""
        if not success or not had_prior_failure:
            return
        with SessionLocal() as db:
            row = db.query(AppSettings).first()
            from ..benchmark_context import effective_docker_memory_enabled

            db_mem = (
                None
                if row is None
                else bool(getattr(row, "docker_memory_enabled", True))
            )
            enabled = effective_docker_memory_enabled(db_mem)
        if not enabled:
            return
        component = vuln.component or (
            vuln.job.component if getattr(vuln, "job", None) else None
        )
        try:
            result = docker_memory.finalize_after_success(
                work,
                component=component,
                identifier=vuln.identifier,
                runtime=runtime,
                phase_started_at=phase_started_at,
            )
        except Exception as exc:  # noqa: BLE001
            live_log.append_vuln(
                vuln.job_id,
                vuln.id,
                f"docker memory 写入失败：{exc}",
                source="pipeline",
                level="WARNING",
            )
            return
        if not result:
            live_log.append_vuln(
                vuln.job_id,
                vuln.id,
                "曾失败后成功，但未产生可沉淀的记忆文档",
                source="pipeline",
                level="DEBUG",
            )
            return
        docs = ", ".join(result.get("docs") or []) or "?"
        live_log.append_vuln(
            vuln.job_id,
            vuln.id,
            f"已沉淀 docker memory（{result.get('action')}）：{docs} → {result.get('dir')}",
            source="pipeline",
            level="INFO",
        )
