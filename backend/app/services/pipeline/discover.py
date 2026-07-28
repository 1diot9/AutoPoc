from __future__ import annotations

import json
from typing import Any

from sqlalchemy.orm import Session, joinedload

from ...config import settings
from ...models import ComponentJob, PhaseRun, SessionLocal, Vulnerability
from .. import paths
from ..codex_runner import CodexResult, codex_runner, load_prompt
from ..crawler_service import crawl_vulnerabilities, write_vulnerabilities_json
from ..live_log import live_log
from .util import first_json_from_result, format_resume_instruction, load_json_file


class DiscoverMixin:
    def _run_discover_only(
        self,
        job_id: int,
        resume: bool | None = None,
        instruction: str | None = None,
    ) -> None:
        """新建/重跑任务只收集漏洞；docker / poc 由全局自动模式或手动触发。"""
        with SessionLocal() as db:
            job = db.get(ComponentJob, job_id)
            if not job:
                return
            job.status = "discovering"
            job.error = None
            db.commit()
            mode_label = "爬虫" if job.mode == "crawler" else "自然语言"
            live_log.append(job_id, f"进入 discover 阶段（{mode_label}）", source="pipeline")

        ok = self._phase_discover(job_id, resume=resume, instruction=instruction)
        if not ok:
            return

        with SessionLocal() as db:
            job = db.get(ComponentJob, job_id)
            if not job:
                return
            vuln_count = (
                db.query(Vulnerability).filter(Vulnerability.job_id == job_id).count()
            )
            job.status = "completed"
            db.commit()
            live_log.append(
                job_id,
                f"discover 完成，已建档 {vuln_count} 条漏洞"
                "（可在漏洞目录启动全局自动模式，或手动触发 docker / poc）",
                source="pipeline",
            )

    def _phase_discover(
        self,
        job_id: int,
        resume: bool | None = None,
        instruction: str | None = None,
    ) -> bool:
        with SessionLocal() as db:
            job = (
                db.query(ComponentJob)
                .options(joinedload(ComponentJob.phase_runs))
                .filter(ComponentJob.id == job_id)
                .first()
            )
            if not job:
                return False
            if job.mode == "crawler":
                return self._phase_discover_crawler(db, job)
            return self._phase_discover_natural_language(
                db, job, resume=resume, instruction=instruction
            )

    def _phase_discover_crawler(self, db: Session, job: ComponentJob) -> bool:
        self._close_stale_discover_runs(db, job, None)
        work = paths.discover_dir(job.id)
        log = paths.phase_log_path(work, "discover", 0)
        run = self._create_phase_run(
            db, phase="discover", job_id=job.id, vulnerability_id=None, log_path=log
        )
        log = paths.phase_log_path(work, "discover", run.id)
        run.log_path = str(log)
        db.commit()

        keyword = (job.input_text or job.component).strip()
        try:
            vulns_data = crawl_vulnerabilities(job.id, keyword)
            write_vulnerabilities_json(work, vulns_data, job.component)
            log.write_text(
                f"crawler discovered {len(vulns_data)} vulnerabilities\n",
                encoding="utf-8",
            )
        except Exception as exc:  # noqa: BLE001
            job.status = "failed"
            job.error = f"crawler failed: {exc}"
            live_log.append(job.id, job.error, source="crawler")
            self._finish_phase_run(
                db,
                run,
                status="failed",
                exit_code=1,
                session_id=None,
                error=job.error,
            )
            return False

        return self._persist_discover_vulns(db, job, run, vulns_data, exit_code=0, session_id=None)

    def _phase_discover_natural_language(
        self,
        db: Session,
        job: ComponentJob,
        resume: bool | None = None,
        instruction: str | None = None,
    ) -> bool:
        prior_session = self.find_discover_session(
            job_id=job.id,
            phase_runs=list(job.phase_runs or []),
        )
        use_resume = bool(prior_session) if resume is None else bool(resume)
        session_id = prior_session if use_resume else None
        if resume is True and not session_id:
            live_log.append(
                job.id,
                "请求接续但无可用 Codex session，改为全新检索",
                source="pipeline",
            )
            use_resume = False

        self._close_stale_discover_runs(db, job, prior_session)

        mode_label = "接续" if use_resume and session_id else "全新"
        live_log.append(
            job.id,
            f"开始 discover 阶段（{mode_label}）"
            + (f" session={session_id}" if session_id else ""),
            source="pipeline",
        )

        work = paths.discover_dir(job.id)
        log = paths.phase_log_path(work, "discover", 0)
        run = self._create_phase_run(
            db, phase="discover", job_id=job.id, vulnerability_id=None, log_path=log
        )
        log = paths.phase_log_path(work, "discover", run.id)
        run.log_path = str(log)
        if session_id:
            run.codex_session = session_id
        db.commit()
        run_id = run.id

        input_path = work / "input.json"
        input_path.write_text(
            json.dumps(
                {
                    "mode": job.mode,
                    "input": job.input_text or job.component,
                    "component": job.component,
                },
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )

        if use_resume and session_id:
            prompt = (
                load_prompt("discover_resume.md")
                + f"\n\n## Input\nRead `{input_path.name}` if needed."
                + "\nContinue writing `vulnerabilities.json`.\n"
                + format_resume_instruction(instruction)
            )
            msg = f"接续 Codex discover session={session_id}"
            if (instruction or "").strip():
                msg += f"（用户指令：{(instruction or '').strip()[:200]}）"
            live_log.append(job.id, msg, source="codex")
        else:
            prompt = (
                load_prompt("discover_nl.md")
                + f"\n\n## Input\nRead `{input_path.name}` "
                "(JSON already on disk; do not expect it inline).\n"
            )
            live_log.append(job.id, "启动 Codex 自然语言漏洞检索…", source="codex")

        conclude_prompt = (
            load_prompt("discover_conclude.md")
            + f"\n\n## Input\nSee `{input_path.name}` on disk if needed.\n"
        )

        def persist_session(sid: str) -> None:
            with SessionLocal() as sdb:
                prow = sdb.get(PhaseRun, run_id)
                if prow and not prow.codex_session:
                    prow.codex_session = sid
                    sdb.commit()

        out_file = work / "vulnerabilities.json"

        def needs_conclude(r: CodexResult) -> bool:
            if getattr(r, "loop_aborted", False):
                return True
            payload = load_json_file(out_file)
            if payload is not None and "vulnerabilities" in payload:
                return False
            return bool(r.session_id) and (
                r.timed_out or r.returncode != 0 or payload is None
            )

        result = codex_runner.run(
            prompt,
            cwd=work,
            timeout=settings.codex_timeout_discover,
            log_path=log,
            session_id=session_id if use_resume else None,
            job_id=job.id,
            stream_label="discover",
            on_session=persist_session,
            conclude_prompt=conclude_prompt,
            conclude_timeout=settings.codex_timeout_conclude,
            needs_conclude=needs_conclude,
        )

        vulns_data: list[dict[str, Any]] = []
        payload = load_json_file(out_file)
        if payload:
            vulns_data = payload.get("vulnerabilities") or []
        if not vulns_data:
            obj = first_json_from_result(result, "vulnerabilities")
            vulns_data = obj.get("vulnerabilities") or []

        if result.returncode != 0 and not vulns_data:
            hint = result.stderr_tail()
            job.status = "failed"
            job.error = (
                f"discover failed (exit {result.returncode}"
                + ("; timed out" if result.timed_out else "")
                + ")"
                + (f"\n{hint}" if hint else "")
            )
            self._finish_phase_run(
                db,
                run,
                status="failed",
                exit_code=result.returncode,
                session_id=result.session_id or session_id,
                error=job.error,
            )
            return False

        return self._persist_discover_vulns(
            db,
            job,
            run,
            vulns_data,
            exit_code=result.returncode,
            session_id=result.session_id or session_id,
        )

    def _persist_discover_vulns(
        self,
        db: Session,
        job: ComponentJob,
        run: PhaseRun,
        vulns_data: list[dict[str, Any]],
        *,
        exit_code: int,
        session_id: str | None,
    ) -> bool:
        existing = db.query(Vulnerability).filter(Vulnerability.job_id == job.id).all()
        for v in existing:
            db.delete(v)
        db.commit()

        from ...vuln_types import resolve_vuln_type_and_severity

        for item in vulns_data:
            vtype, severity = resolve_vuln_type_and_severity(item if isinstance(item, dict) else {})
            db.add(
                Vulnerability(
                    job_id=job.id,
                    identifier=str(item.get("identifier") or "UNKNOWN"),
                    title=str(item.get("title") or item.get("identifier") or "untitled"),
                    summary=item.get("summary"),
                    vuln_type=vtype,
                    severity=severity,
                    source_url=item.get("source_url"),
                    affected_versions=item.get("affected_versions"),
                    status="discovered",
                )
            )
        db.commit()
        live_log.append(job.id, f"已建档 {len(vulns_data)} 条漏洞", source="pipeline")
        self._finish_phase_run(
            db,
            run,
            status="succeeded",
            exit_code=exit_code,
            session_id=session_id,
        )
        return True
