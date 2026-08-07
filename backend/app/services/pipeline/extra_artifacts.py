"""可选补产出：Enten（老逻辑）与自定义单文件。不走 Reviewer，不降级 completed。"""

from __future__ import annotations

import json
import threading
from typing import Any

from sqlalchemy.orm import Session, joinedload

from ...config import ROOT_DIR, settings
from ...models import PhaseRun, SessionLocal, Vulnerability
from .. import custom_artifacts, paths
from ..aliases import parse_aliases
from ..codex_runner import codex_runner, load_prompt
from ..enten_exp import has_enten_pair
from ..live_log import live_log
from ..llm_settings import resolve_role_llm_from_db
from .util import poc_has_enten_pair


class ExtraArtifactsMixin:
    def _close_stale_extra_runs(
        self, db: Session, vuln: Vulnerability, phase: str, salvage_session: str | None
    ) -> None:
        self._close_stale_phase_runs(db, vuln, phase, salvage_session)

    def _write_vuln_context(self, work, vuln: Vulnerability, *, is_closed: bool) -> None:
        env_meta: dict[str, Any] = {}
        if vuln.docker_env:
            env_meta = {
                "image": vuln.docker_env.image,
                "container_id": vuln.docker_env.container_id,
                "container_name": vuln.docker_env.container_name,
                "host_port": vuln.docker_env.host_port,
                "container_port": vuln.docker_env.container_port,
                "jdwp_host_port": vuln.docker_env.jdwp_host_port,
                "jdwp_container_port": vuln.docker_env.jdwp_container_port,
                "inspect_host_port": vuln.docker_env.inspect_host_port,
                "inspect_container_port": vuln.docker_env.inspect_container_port,
                "debugpy_host_port": vuln.docker_env.debugpy_host_port,
                "debugpy_container_port": vuln.docker_env.debugpy_container_port,
                "runtime": vuln.docker_env.runtime,
                "target_url": vuln.docker_env.target_url,
                "status": vuln.docker_env.status,
                "notes": vuln.docker_env.compose_or_run_notes,
            }
        if is_closed:
            env_meta.setdefault("accepted", True)
            env_meta.setdefault("status", "external")
            if vuln.job and vuln.job.target_url and not env_meta.get("target_url"):
                env_meta["target_url"] = vuln.job.target_url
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
                    "component": vuln.component or (vuln.job.component if vuln.job else None),
                    "aliases": parse_aliases(vuln.aliases),
                    "closed_source": is_closed,
                },
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        (work / "env.json").write_text(
            json.dumps(env_meta, indent=2, ensure_ascii=False), encoding="utf-8"
        )

    def _inline_enten_format(self) -> str:
        parts: list[str] = []
        enten_format = ROOT_DIR / "templates" / "enten-format.md"
        if enten_format.exists():
            parts.append(
                "\n\n## Enten format reference (inlined)\n\n"
                + enten_format.read_text(encoding="utf-8")
                + "\n"
            )
        enten_example = (
            ROOT_DIR / "templates" / "examples" / "enten" / "ecology9" / "mod_rce.go"
        )
        enten_example_yml = (
            ROOT_DIR / "templates" / "examples" / "enten" / "ecology9" / "mod_rce.yml"
        )
        if enten_example.exists() and enten_example_yml.exists():
            parts.append(
                "\n\n## Enten skeleton example (.go)\n\n```go\n"
                + enten_example.read_text(encoding="utf-8")
                + "\n```\n\n## Enten skeleton example (.yml)\n\n```yaml\n"
                + enten_example_yml.read_text(encoding="utf-8")
                + "\n```\n"
            )
        return "".join(parts)

    def _phase_enten(
        self,
        vuln_id: int,
        *,
        cancel_event: threading.Event | None = None,
    ) -> bool:
        """补跑 Enten；保持 completed；成功=has_enten_pair。"""
        with SessionLocal() as db:
            vuln = (
                db.query(Vulnerability)
                .options(
                    joinedload(Vulnerability.job),
                    joinedload(Vulnerability.docker_env),
                    joinedload(Vulnerability.phase_runs),
                )
                .filter(Vulnerability.id == vuln_id)
                .first()
            )
            if not vuln:
                return False

            prior_status = vuln.status
            exp = paths.exp_dir(vuln.job_id, vuln.id)
            if poc_has_enten_pair(exp):
                live_log.append_vuln(
                    vuln.job_id,
                    vuln.id,
                    "Enten 配对已存在，跳过补跑",
                    source="pipeline",
                    level="INFO",
                )
                return True

            self._close_stale_extra_runs(db, vuln, "enten", None)
            # 不改 completed；仅记 phase_run
            live_log.append_vuln(
                vuln.job_id,
                vuln.id,
                "开始 Enten 补跑阶段",
                source="pipeline",
                level="INFO",
            )

            work = paths.vuln_dir(vuln.job_id, vuln.id)
            log = paths.phase_log_path(work, "enten", 0)
            run = self._create_phase_run(
                db,
                phase="enten",
                job_id=vuln.job_id,
                vulnerability_id=vuln.id,
                log_path=log,
            )
            log = paths.phase_log_path(work, "enten", run.id)
            run.log_path = str(log)
            db.commit()
            run_id = run.id
            job_id = vuln.job_id
            identifier = vuln.identifier
            is_closed = bool(vuln.job and vuln.job.mode == "closed_source")
            self._write_vuln_context(work, vuln, is_closed=is_closed)

            report = paths.report_path(job_id, vuln.id)
            poc = paths.poc_dir(job_id, vuln.id)
            prompt = (
                load_prompt("enten_artifact.md")
                + "\n\n## Context\n"
                f"- Vulnerability root (cwd): `{work}`\n"
                f"- Write Enten under: `{exp}`\n"
                f"- Existing report: `{report}`\n"
                f"- Existing poc: `{poc}`\n"
                "Read `vuln.json` / `env.json` / report / poc as needed.\n"
                + self._inline_enten_format()
            )

            def persist_session(sid: str) -> None:
                with SessionLocal() as sdb:
                    prow = sdb.get(PhaseRun, run_id)
                    if prow and not prow.codex_session:
                        prow.codex_session = sid
                        sdb.commit()

            result = codex_runner.run(
                prompt,
                cwd=work,
                timeout=settings.codex_timeout_poc,
                log_path=log,
                session_id=None,
                job_id=job_id,
                vuln_id=vuln.id,
                stream_label=f"enten:{identifier}",
                on_session=persist_session,
                cancel_event=cancel_event,
                llm=resolve_role_llm_from_db("worker"),
            )

            ok = has_enten_pair(exp)
            with SessionLocal() as db2:
                run2 = db2.get(PhaseRun, run_id)
                vuln2 = db2.get(Vulnerability, vuln_id)
                if run2:
                    self._finish_phase_run(
                        db2,
                        run2,
                        status="succeeded" if ok else "failed",
                        exit_code=result.returncode,
                        session_id=result.session_id,
                        error=None if ok else "Enten 配对 .go+.yml 未落盘",
                        **self._tokens_from_result(result),
                    )
                if vuln2 and prior_status == "completed":
                    vuln2.status = "completed"
                db2.commit()

            live_log.append_vuln(
                job_id,
                vuln_id,
                "Enten 补跑成功" if ok else "Enten 补跑未通过检测（保持核心 completed）",
                source="pipeline",
                level="INFO" if ok else "WARNING",
            )
            return ok

    def _phase_custom(
        self,
        vuln_id: int,
        custom_name: str,
        *,
        cancel_event: threading.Event | None = None,
    ) -> bool:
        """补跑自定义单文件；保持 completed；成功=name/name.ext 非空。"""
        tpl = custom_artifacts.get_template(custom_name)
        if not tpl:
            with SessionLocal() as db:
                vuln = db.get(Vulnerability, vuln_id)
                jid = vuln.job_id if vuln else 0
            live_log.append_vuln(
                jid,
                vuln_id,
                f"自定义模版不存在：{custom_name}",
                source="pipeline",
                level="ERROR",
            )
            return False

        with SessionLocal() as db:
            vuln = (
                db.query(Vulnerability)
                .options(
                    joinedload(Vulnerability.job),
                    joinedload(Vulnerability.docker_env),
                    joinedload(Vulnerability.phase_runs),
                )
                .filter(Vulnerability.id == vuln_id)
                .first()
            )
            if not vuln:
                return False

            prior_status = vuln.status
            job_id = vuln.job_id
            work = paths.vuln_dir(job_id, vuln.id)
            out_file = paths.custom_output_file(job_id, vuln.id, tpl.name, tpl.ext)
            if custom_artifacts.custom_single_file_present(work, tpl.name, tpl.ext):
                live_log.append_vuln(
                    job_id,
                    vuln.id,
                    f"自定义产出已存在：{tpl.name}/{tpl.name}.{tpl.ext}",
                    source="pipeline",
                    level="INFO",
                )
                return True

            phase = f"custom:{tpl.name}"
            self._close_stale_extra_runs(db, vuln, phase, None)
            live_log.append_vuln(
                job_id,
                vuln.id,
                f"开始自定义补跑：{tpl.name}/{tpl.name}.{tpl.ext}",
                source="pipeline",
                level="INFO",
            )

            log = paths.phase_log_path(work, f"custom_{tpl.name}", 0)
            run = self._create_phase_run(
                db,
                phase=phase,
                job_id=job_id,
                vulnerability_id=vuln.id,
                log_path=log,
            )
            log = paths.phase_log_path(work, f"custom_{tpl.name}", run.id)
            run.log_path = str(log)
            db.commit()
            run_id = run.id
            identifier = vuln.identifier
            is_closed = bool(vuln.job and vuln.job.mode == "closed_source")
            self._write_vuln_context(work, vuln, is_closed=is_closed)

            # 确保输出目录存在
            paths.custom_output_dir(job_id, vuln.id, tpl.name)

            report = paths.report_path(job_id, vuln.id)
            poc = paths.poc_dir(job_id, vuln.id)
            rel_out = f"{tpl.name}/{tpl.name}.{tpl.ext}"
            prompt = (
                load_prompt("custom_artifact.md")
                + "\n\n## Template prompt\n\n"
                + tpl.prompt
                + custom_artifacts.format_docs_block(tpl)
                + "\n\n## Context\n"
                f"- Vulnerability root (cwd): `{work}`\n"
                f"- **Required output path**: `{out_file}` (relative: `{rel_out}`)\n"
                f"- Existing report: `{report}`\n"
                f"- Existing poc: `{poc}`\n"
                "Read `vuln.json` / `env.json` / report / poc as needed.\n"
            )

            def persist_session(sid: str) -> None:
                with SessionLocal() as sdb:
                    prow = sdb.get(PhaseRun, run_id)
                    if prow and not prow.codex_session:
                        prow.codex_session = sid
                        sdb.commit()

            result = codex_runner.run(
                prompt,
                cwd=work,
                timeout=settings.codex_timeout_poc,
                log_path=log,
                session_id=None,
                job_id=job_id,
                vuln_id=vuln.id,
                stream_label=f"custom:{tpl.name}:{identifier}",
                on_session=persist_session,
                cancel_event=cancel_event,
                llm=resolve_role_llm_from_db("worker"),
            )

            ok = custom_artifacts.custom_single_file_present(work, tpl.name, tpl.ext)
            with SessionLocal() as db2:
                run2 = db2.get(PhaseRun, run_id)
                vuln2 = db2.get(Vulnerability, vuln_id)
                if run2:
                    self._finish_phase_run(
                        db2,
                        run2,
                        status="succeeded" if ok else "failed",
                        exit_code=result.returncode,
                        session_id=result.session_id,
                        error=None if ok else f"未写出 {rel_out}",
                        **self._tokens_from_result(result),
                    )
                if vuln2 and prior_status == "completed":
                    vuln2.status = "completed"
                db2.commit()

            live_log.append_vuln(
                job_id,
                vuln_id,
                f"自定义补跑成功：{rel_out}"
                if ok
                else f"自定义补跑未通过检测：{rel_out}（保持核心 completed）",
                source="pipeline",
                level="INFO" if ok else "WARNING",
            )
            return ok
