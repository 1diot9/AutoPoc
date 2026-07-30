from __future__ import annotations

import json
import threading
from typing import Any

from sqlalchemy.orm import joinedload

from ...config import settings
from ...models import DockerEnv, PhaseRun, SessionLocal, Vulnerability
from .. import paths
from ..codex_runner import CodexResult, codex_runner, load_prompt
from ..docker_service import build_target_url, docker_service
from ..live_log import live_log
from .util import (
    ensure_failure_reason,
    first_json_from_result,
    format_failure_reason_context,
    format_resume_instruction,
    lab_container_naming,
    load_json_file,
)


class DockerMixin:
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
            running, _ = docker_service.count_running()
            if running >= limits.max_containers:
                vuln.status = "failed"
                vuln.error = f"max containers reached ({limits.max_containers})"
                db.commit()
                return False

            prior_session = self.find_docker_session(
                job_id=vuln.job_id,
                vuln_id=vuln.id,
                phase_runs=list(vuln.phase_runs or []),
            )
            use_resume = bool(prior_session) if resume is None else bool(resume)
            session_id = prior_session if use_resume else None
            if resume is True and not session_id:
                live_log.append_vuln(
                    vuln.job_id,
                    vuln.id,
                    "请求接续但无可用 Codex session，改为全新构建",
                    source="pipeline",
                    level="WARNING",
                )
                use_resume = False

            self._close_stale_phase_runs(db, vuln, "docker", prior_session)

            vuln.status = "docker_building"
            vuln.error = None
            db.commit()
            mode_label = "接续" if use_resume and session_id else "全新"
            live_log.append_vuln(
                vuln.job_id,
                vuln.id,
                f"开始 docker 阶段（{mode_label}）"
                + (f" session={session_id}" if session_id else ""),
                source="pipeline",
                level="INFO",
            )

            work = paths.docker_dir(vuln.job_id, vuln.id)
            log = paths.phase_log_path(work, "docker", 0)
            run = self._create_phase_run(
                db,
                phase="docker",
                job_id=vuln.job_id,
                vulnerability_id=vuln.id,
                log_path=log,
            )
            log = paths.phase_log_path(work, "docker", run.id)
            run.log_path = str(log)
            if session_id:
                run.codex_session = session_id
            db.commit()
            run_id = run.id

            naming = lab_container_naming(vuln.identifier, vuln.id)
            (work / "vuln.json").write_text(
                json.dumps(
                    {
                        "id": vuln.id,
                        "identifier": vuln.identifier,
                        "title": vuln.title,
                        "summary": vuln.summary,
                        "vuln_type": vuln.vuln_type,
                        "severity": vuln.severity,
                        "source_url": vuln.source_url,
                        "affected_versions": vuln.affected_versions,
                        "component": vuln.component or vuln.job.component,
                        "naming": naming,
                    },
                    indent=2,
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            (work / "limits.json").write_text(
                json.dumps(
                    {
                        "memory": limits.default_container_memory,
                        "cpus": limits.default_container_cpus,
                        "max_containers": limits.max_containers,
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            failure_ctx = format_failure_reason_context(work)
            user_dir = format_resume_instruction(instruction)
            instr_note = ""
            if (instruction or "").strip():
                instr_note = f"（用户指令：{(instruction or '').strip()[:200]}）"
            if use_resume and session_id:
                prompt = (
                    load_prompt("docker_resume.md")
                    + "\n\n## Context files\nRead `vuln.json` and `limits.json` if needed.\n"
                    + failure_ctx
                    + user_dir
                )
                live_log.append_vuln(
                    vuln.job_id,
                    vuln.id,
                    f"接续 Codex Docker session={session_id}{instr_note}",
                    source="codex",
                    level="INFO",
                )
            else:
                prompt = (
                    load_prompt("docker.md")
                    + "\n\n## Context files\nRead `vuln.json` and `limits.json` "
                    "(JSON already on disk; do not expect them inline).\n"
                    + failure_ctx
                    + user_dir
                )
                live_log.append_vuln(
                    vuln.job_id,
                    vuln.id,
                    f"启动 Codex 构建 Docker{instr_note}",
                    source="codex",
                    level="INFO",
                )

            conclude_prompt = load_prompt("docker_conclude.md") + "\n"
            env_file = work / "env.json"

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
                job_id=vuln.job_id,
                vuln_id=vuln.id,
                stream_label=f"docker:{vuln.identifier}",
                on_session=persist_session,
                conclude_prompt=conclude_prompt,
                conclude_timeout=settings.codex_timeout_conclude,
                needs_conclude=needs_conclude,
                cancel_event=cancel_event,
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
            docker_env.runtime = env_meta.get("runtime")
            docker_env.target_url = env_meta.get("target_url") or build_target_url(
                docker_env.host_port
            )
            docker_env.memory_limit = limits.default_container_memory
            docker_env.cpu_limit = limits.default_container_cpus
            docker_env.compose_or_run_notes = env_meta.get("notes")
            if docker_env.container_id:
                docker_env.status = docker_service.container_status(docker_env.container_id)
            else:
                docker_env.status = env_meta.get("status") or "absent"

            final_session = result.session_id or session_id
            accepted = bool(env_meta.get("accepted", bool(docker_env.container_id)))
            if accepted and docker_env.status == "running":
                # docker 成功：本阶段失败原因已过时；vuln completed 时还会清 poc 侧
                if paths.clear_failure_reason(work):
                    live_log.append_vuln(
                        vuln.job_id,
                        vuln.id,
                        "已删除 docker/failure_reason.md（靶场就绪）",
                        source="pipeline",
                        level="INFO",
                    )
                vuln.status = "docker_ready"
                self._finish_phase_run(
                    db,
                    run,
                    status="succeeded",
                    exit_code=result.returncode,
                    session_id=final_session,
                )
                db.commit()
                return True

            vuln.status = "failed"
            vuln.error = env_meta.get("notes") or f"docker phase failed (exit {result.returncode})"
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
                exit_code=result.returncode,
                session_id=final_session,
                error=vuln.error,
            )
            db.commit()
            return False
