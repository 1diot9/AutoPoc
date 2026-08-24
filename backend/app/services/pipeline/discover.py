from __future__ import annotations

import json
from typing import Any

from sqlalchemy.orm import Session, joinedload

from ...config import ROOT_DIR, settings
from ...models import ComponentJob, DockerEnv, PhaseRun, SessionLocal, Vulnerability
from .. import paths
from ..aliases import dumps_aliases, parse_aliases
from ..codex_mcp import mcp_allowlist_for
from ..codex_runner import CodexResult, codex_runner, load_prompt
from ..crawler_service import crawl_vulnerabilities, write_vulnerabilities_json
from ..live_log import live_log
from ..llm_settings import resolve_role_llm_from_db
from ...component_label import normalize_component_label
from .util import (
    extract_cve_id,
    first_json_from_result,
    format_resume_instruction,
    load_json_file,
)


class DiscoverMixin:
    def _run_discover_only(
        self,
        job_id: int,
        resume: bool | None = None,
        instruction: str | None = None,
    ) -> None:
        """新建/重跑任务收集漏洞；闭源任务随后自动跑 poc。"""
        with SessionLocal() as db:
            job = db.get(ComponentJob, job_id)
            if not job:
                return
            job.status = "discovering"
            job.error = None
            db.commit()
            if job.mode == "crawler":
                mode_label = "爬虫"
            elif job.mode == "closed_source":
                mode_label = "闭源判别"
            else:
                mode_label = "自然语言"
            live_log.append(
                job_id, f"进入 discover 阶段（{mode_label}）", source="pipeline", level="INFO"
            )
            is_closed = job.mode == "closed_source"

        ok = self._phase_discover(job_id, resume=resume, instruction=instruction)
        if not ok:
            return

        if is_closed:
            # 闭源：判别完成后进入任务内自动 poc
            self._run_closed_job_pocs(job_id)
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
                level="INFO",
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
                .options(
                    joinedload(ComponentJob.phase_runs),
                    joinedload(ComponentJob.vulnerabilities),
                )
                .filter(ComponentJob.id == job_id)
                .first()
            )
            if not job:
                return False
            if job.mode == "crawler":
                return self._phase_discover_crawler(db, job)
            if job.mode == "closed_source":
                return self._phase_discover_closed_source(
                    db, job, resume=resume, instruction=instruction
                )
            return self._phase_discover_natural_language(
                db, job, resume=resume, instruction=instruction
            )

    def _known_vuln_records(self, job: ComponentJob) -> list[dict[str, Any]]:
        rows = list(job.vulnerabilities or [])
        rows.sort(key=lambda v: v.id)
        out: list[dict[str, Any]] = []
        for v in rows:
            out.append(
                {
                    "identifier": v.identifier,
                    "title": v.title,
                    "summary": v.summary,
                    "component": v.component,
                    "vuln_type": v.vuln_type,
                    "aliases": parse_aliases(v.aliases),
                    "source_url": v.source_url,
                    "affected_versions": v.affected_versions,
                    "status": v.status,
                }
            )
        return out

    def _global_known_cves(self, db: Session) -> list[str]:
        """全库已建档 CVE（去重排序），用于 discover 上下文与入库跳过。"""
        rows = db.query(Vulnerability.identifier).all()
        cves: set[str] = set()
        for (ident,) in rows:
            cve = extract_cve_id(ident)
            if cve:
                cves.add(cve)
        return sorted(cves)

    def _write_known_vulnerabilities(
        self, db: Session, job: ComponentJob, work
    ) -> list[dict[str, Any]]:
        """将本任务已入库漏洞 + 全库 CVE 列表写成上下文。不会被删除。"""
        known = self._known_vuln_records(job)
        known_cves = self._global_known_cves(db)
        path = work / "known_vulnerabilities.json"
        path.write_text(
            json.dumps(
                {
                    "component": job.component,
                    "count": len(known),
                    "known_cves": known_cves,
                    "note": (
                        "Job-local entries are already catalogued. "
                        "known_cves lists every CVE already in AutoPoc (any job). "
                        "Discover NEW identifiers only; skip any CVE in known_cves. "
                        "Do not delete catalogued vulns."
                    ),
                    "vulnerabilities": known,
                },
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        return known

    def _phase_discover_crawler(self, db: Session, job: ComponentJob) -> bool:
        self._close_stale_discover_runs(db, job, None)
        work = paths.discover_dir(job.id)
        known = self._write_known_vulnerabilities(db, job, work)
        if known:
            live_log.append(
                job.id,
                f"保留已入库 {len(known)} 条漏洞，爬虫仅追加新 CVE",
                source="pipeline",
                level="INFO",
            )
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
            live_log.append(job.id, job.error, source="crawler", level="ERROR")
            self._finish_phase_run(
                db,
                run,
                status="failed",
                exit_code=1,
                session_id=None,
                error=job.error,
            )
            return False

        return self._persist_discover_vulns(
            db, job, run, vulns_data, exit_code=0, session_id=None, default_component=job.component
        )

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
                level="WARNING",
            )
            use_resume = False

        self._close_stale_discover_runs(db, job, prior_session)

        mode_label = "接续" if use_resume and session_id else "全新"
        live_log.append(
            job.id,
            f"开始 discover 阶段（{mode_label}）"
            + (f" session={session_id}" if session_id else ""),
            source="pipeline",
            level="INFO",
        )

        work = paths.discover_dir(job.id)
        known = self._write_known_vulnerabilities(db, job, work)
        if known:
            live_log.append(
                job.id,
                f"已写入 known_vulnerabilities.json（本任务 {len(known)} 条；"
                "全库已知 CVE 见 known_cves），重跑仅追加新 CVE",
                source="pipeline",
                level="INFO",
            )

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

        known_hint = (
            "\nAlso read `known_vulnerabilities.json` — job-local entries are already "
            "catalogued; `known_cves` lists every CVE already in AutoPoc (any job). "
            "Discover **new** identifiers only; skip any CVE in `known_cves`. "
            "Never ask to delete existing catalogued vulns.\n"
        )

        if use_resume and session_id:
            prompt = (
                load_prompt("discover_resume.md")
                + f"\n\n## Input\nRead `{input_path.name}` if needed."
                + known_hint
                + "\nContinue writing `vulnerabilities.json`.\n"
                + format_resume_instruction(instruction)
            )
            msg = f"接续 Codex discover session={session_id}"
            if (instruction or "").strip():
                msg += f"（用户指令：{(instruction or '').strip()[:200]}）"
            live_log.append(job.id, msg, source="codex", level="INFO")
        else:
            prompt = (
                load_prompt("discover_nl.md")
                + f"\n\n## Input\nRead `{input_path.name}` "
                "(JSON already on disk; do not expect it inline).\n"
                + known_hint
            )
            live_log.append(
                job.id, "启动 Codex 自然语言漏洞检索…", source="codex", level="INFO"
            )

        conclude_prompt = (
            load_prompt("discover_conclude.md")
            + f"\n\n## Input\nSee `{input_path.name}` on disk if needed.\n"
            + known_hint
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
            llm=resolve_role_llm_from_db("worker"),
            mcp_allowlist=mcp_allowlist_for(phase="discover"),
        )

        vulns_data: list[dict[str, Any]] = []
        payload = load_json_file(out_file)
        default_component = job.component
        if payload:
            vulns_data = payload.get("vulnerabilities") or []
            top_comp = payload.get("component")
            if isinstance(top_comp, str) and top_comp.strip():
                default_component = normalize_component_label(top_comp.strip()) or top_comp.strip()
        if not vulns_data:
            obj = first_json_from_result(result, "vulnerabilities")
            vulns_data = obj.get("vulnerabilities") or []
            top_comp = obj.get("component")
            if isinstance(top_comp, str) and top_comp.strip():
                default_component = normalize_component_label(top_comp.strip()) or top_comp.strip()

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

        # 保证磁盘有合法 vulnerabilities.json，供 Pass2 基线去重
        if payload is None or "vulnerabilities" not in (payload or {}):
            write_vulnerabilities_json(work, vulns_data, default_component or job.component)

        if not vulns_data and known:
            # 重跑未发现新洞：仍算成功，保留旧建档
            live_log.append(
                job.id,
                "未发现新漏洞；已入库记录保持不变",
                source="pipeline",
                level="INFO",
            )
            self._finish_phase_run(
                db,
                run,
                status="succeeded",
                exit_code=result.returncode,
                session_id=result.session_id or session_id,
            )
        else:
            ok = self._persist_discover_vulns(
                db,
                job,
                run,
                vulns_data,
                exit_code=result.returncode,
                session_id=result.session_id or session_id,
                default_component=default_component,
            )
            if not ok:
                return False

        # Pass2：新 Codex session 调用 GHSA 爬虫补漏（失败不回滚 Pass1）
        self._phase_discover_ghsa_supplement(db, job, work)
        return True

    def _phase_discover_ghsa_supplement(
        self,
        db: Session,
        job: ComponentJob,
        work,
    ) -> None:
        """自然语言 discover 第二轮：Codex 调用 GHSA 脚本核验并合并。"""
        # 刷新本任务漏洞上下文（Pass1 可能刚入库）
        db.refresh(job)
        job = (
            db.query(ComponentJob)
            .options(joinedload(ComponentJob.vulnerabilities))
            .filter(ComponentJob.id == job.id)
            .first()
        )
        if not job:
            return

        self._close_stale_discover_ghsa_runs(db, job)
        self._write_known_vulnerabilities(db, job, work)

        script = ROOT_DIR / "tools" / "discover" / "ghsa_crawl.py"
        if not script.is_file():
            live_log.append(
                job.id,
                f"GHSA 补漏跳过：脚本不存在 {script}",
                source="pipeline",
                level="WARNING",
            )
            return

        log = paths.phase_log_path(work, "discover_ghsa", 0)
        run = self._create_phase_run(
            db,
            phase="discover_ghsa",
            job_id=job.id,
            vulnerability_id=None,
            log_path=log,
        )
        log = paths.phase_log_path(work, "discover_ghsa", run.id)
        run.log_path = str(log)
        db.commit()
        run_id = run.id

        keyword = normalize_component_label(job.component) or (
            (job.component or job.input_text or "").strip()[:128] or "unknown"
        )
        input_path = work / "input.json"
        out_file = work / "vulnerabilities.json"
        ghsa_out = work / "ghsa_new.json"

        known_hint = (
            "\nAlso read `known_vulnerabilities.json` — skip catalogued CVEs / identifiers. "
            "Never delete existing entries in `vulnerabilities.json`.\n"
        )
        script_hint = (
            f"\n## GHSA crawler script\n"
            f"Absolute path: `{script}`\n"
            f"Run from this working directory, e.g.\n"
            f"```bash\n"
            f"python3 {script} --keyword {keyword} "
            f"--baseline vulnerabilities.json --known known_vulnerabilities.json "
            f"--output ghsa_new.json\n"
            f"```\n"
            f"Optional: set `GITHUB_TOKEN` for higher GitHub API rate limits.\n"
        )

        prompt = (
            load_prompt("discover_ghsa.md")
            + f"\n\n## Input\nRead `{input_path.name}` "
            "(JSON already on disk; do not expect it inline).\n"
            + known_hint
            + script_hint
        )
        conclude_prompt = (
            load_prompt("discover_ghsa_conclude.md")
            + f"\n\n## Input\nSee `{input_path.name}` on disk if needed.\n"
            + known_hint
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
            payload = load_json_file(out_file)
            if payload is not None and "vulnerabilities" in payload:
                # Pass2 至少应尝试写出 ghsa_new.json；若脚本未跑且超时则收尾
                if ghsa_out.is_file():
                    return False
            return bool(r.session_id) and (
                r.timed_out or r.returncode != 0 or payload is None
            )

        live_log.append(
            job.id,
            "启动 Codex GHSA 补漏（第二轮 discover）…",
            source="codex",
            level="INFO",
        )

        try:
            result = codex_runner.run(
                prompt,
                cwd=work,
                timeout=settings.codex_timeout_discover,
                log_path=log,
                session_id=None,
                job_id=job.id,
                stream_label="discover-ghsa",
                on_session=persist_session,
                conclude_prompt=conclude_prompt,
                conclude_timeout=settings.codex_timeout_conclude,
                needs_conclude=needs_conclude,
                llm=resolve_role_llm_from_db("worker"),
                mcp_allowlist=mcp_allowlist_for(phase="discover"),
            )
        except Exception as exc:  # noqa: BLE001
            live_log.append(
                job.id,
                f"GHSA 补漏异常（保留首轮结果）: {exc}",
                source="pipeline",
                level="WARNING",
            )
            self._finish_phase_run(
                db,
                run,
                status="failed",
                exit_code=1,
                session_id=None,
                error=str(exc),
            )
            return

        vulns_data: list[dict[str, Any]] = []
        payload = load_json_file(out_file)
        default_component = job.component
        if payload:
            vulns_data = payload.get("vulnerabilities") or []
            top_comp = payload.get("component")
            if isinstance(top_comp, str) and top_comp.strip():
                default_component = (
                    normalize_component_label(top_comp.strip()) or top_comp.strip()
                )
        if not vulns_data:
            obj = first_json_from_result(result, "vulnerabilities")
            vulns_data = obj.get("vulnerabilities") or []

        if result.returncode != 0 and not ghsa_out.is_file() and not vulns_data:
            live_log.append(
                job.id,
                f"GHSA 补漏失败（exit {result.returncode}；保留首轮已入库结果）",
                source="pipeline",
                level="WARNING",
            )
            self._finish_phase_run(
                db,
                run,
                status="failed",
                exit_code=result.returncode,
                session_id=result.session_id,
                error=result.stderr_tail() or "discover_ghsa failed",
            )
            return

        # 仅追加入库；全库 CVE 去重由 _persist_discover_vulns 处理
        self._persist_discover_vulns(
            db,
            job,
            run,
            vulns_data,
            exit_code=result.returncode,
            session_id=result.session_id,
            default_component=default_component,
        )

    def _phase_discover_closed_source(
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
                "请求接续但无可用 Codex session，改为全新判别",
                source="pipeline",
                level="WARNING",
            )
            use_resume = False

        self._close_stale_discover_runs(db, job, prior_session)

        mode_label = "接续" if use_resume and session_id else "全新"
        live_log.append(
            job.id,
            f"开始闭源 discover（{mode_label}）"
            + (f" session={session_id}" if session_id else ""),
            source="pipeline",
            level="INFO",
        )

        work = paths.discover_dir(job.id)
        docs = paths.docs_dir(job.id)
        known = self._write_known_vulnerabilities(db, job, work)
        if known:
            live_log.append(
                job.id,
                f"已写入 known_vulnerabilities.json（本任务 {len(known)} 条），重跑仅追加新洞",
                source="pipeline",
                level="INFO",
            )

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

        doc_names = sorted(p.name for p in docs.iterdir() if p.is_file())
        input_path = work / "input.json"
        input_path.write_text(
            json.dumps(
                {
                    "mode": job.mode,
                    "input": job.input_text or "",
                    "component": job.component,
                    "target_url": job.target_url,
                    "docs": doc_names,
                    "docs_dir": "../docs",
                },
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )

        known_hint = (
            "\nAlso read `known_vulnerabilities.json` — job-local entries are already "
            "catalogued. Emit **new** issues only; never delete catalogued vulns.\n"
            "Read all files under `../docs/` for evidence.\n"
        )

        if use_resume and session_id:
            prompt = (
                load_prompt("discover_closed_resume.md")
                + f"\n\n## Input\nRead `{input_path.name}` if needed."
                + known_hint
                + "\nContinue writing `vulnerabilities.json`.\n"
                + format_resume_instruction(instruction)
            )
            msg = f"接续 Codex 闭源 discover session={session_id}"
            if (instruction or "").strip():
                msg += f"（用户指令：{(instruction or '').strip()[:200]}）"
            live_log.append(job.id, msg, source="codex", level="INFO")
        else:
            prompt = (
                load_prompt("discover_closed.md")
                + f"\n\n## Input\nRead `{input_path.name}` "
                "(JSON already on disk; do not expect it inline).\n"
                + known_hint
            )
            live_log.append(
                job.id, "启动 Codex 闭源漏洞判别…", source="codex", level="INFO"
            )

        conclude_prompt = (
            load_prompt("discover_closed_conclude.md")
            + f"\n\n## Input\nSee `{input_path.name}` on disk if needed.\n"
            + known_hint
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
            llm=resolve_role_llm_from_db("worker"),
            mcp_allowlist=mcp_allowlist_for(phase="discover"),
        )

        vulns_data: list[dict[str, Any]] = []
        payload = load_json_file(out_file)
        default_component = job.component
        if payload:
            vulns_data = payload.get("vulnerabilities") or []
            top_comp = payload.get("component")
            if isinstance(top_comp, str) and top_comp.strip():
                default_component = normalize_component_label(top_comp.strip()) or top_comp.strip()
        if not vulns_data:
            obj = first_json_from_result(result, "vulnerabilities")
            vulns_data = obj.get("vulnerabilities") or []
            top_comp = obj.get("component")
            if isinstance(top_comp, str) and top_comp.strip():
                default_component = normalize_component_label(top_comp.strip()) or top_comp.strip()

        if result.returncode != 0 and not vulns_data:
            hint = result.stderr_tail()
            job.status = "failed"
            job.error = (
                f"closed-source discover failed (exit {result.returncode}"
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

        if not vulns_data and known:
            live_log.append(
                job.id,
                "未发现新漏洞；已入库记录保持不变",
                source="pipeline",
                level="INFO",
            )
            self._finish_phase_run(
                db,
                run,
                status="succeeded",
                exit_code=result.returncode,
                session_id=result.session_id or session_id,
            )
            return True

        if not vulns_data:
            job.status = "failed"
            job.error = "闭源判别未产出任何漏洞"
            self._finish_phase_run(
                db,
                run,
                status="failed",
                exit_code=result.returncode,
                session_id=result.session_id or session_id,
                error=job.error,
            )
            live_log.append(job.id, job.error, source="pipeline", level="ERROR")
            return False

        return self._persist_closed_source_vulns(
            db,
            job,
            run,
            vulns_data,
            exit_code=result.returncode,
            session_id=result.session_id or session_id,
            default_component=default_component,
        )

    def _next_closed_source_seq(self, db: Session, job_id: int) -> int:
        prefix = f"CS-{job_id}-"
        rows = (
            db.query(Vulnerability.identifier)
            .filter(Vulnerability.job_id == job_id)
            .all()
        )
        max_seq = 0
        for (ident,) in rows:
            if not ident or not ident.startswith(prefix):
                continue
            tail = ident[len(prefix) :]
            if tail.isdigit():
                max_seq = max(max_seq, int(tail))
        return max_seq + 1

    def _persist_closed_source_vulns(
        self,
        db: Session,
        job: ComponentJob,
        run: PhaseRun,
        vulns_data: list[dict[str, Any]],
        *,
        exit_code: int,
        session_id: str | None,
        default_component: str | None = None,
    ) -> bool:
        """系统命名 CS-{job}-{seq}；按标题去重；写入 external DockerEnv。"""
        from ...vuln_types import resolve_vuln_type_and_severity

        fallback_comp = normalize_component_label(default_component or job.component or "")
        existing = (
            db.query(Vulnerability)
            .filter(Vulnerability.job_id == job.id)
            .all()
        )
        known_titles = {
            (v.title or "").strip().casefold() for v in existing if (v.title or "").strip()
        }
        known_alias_keys: set[str] = set()
        for v in existing:
            for a in parse_aliases(v.aliases):
                known_alias_keys.add(a.casefold())

        seq = self._next_closed_source_seq(db, job.id)
        target_url = (job.target_url or "").strip() or None
        added = 0
        skipped = 0

        for item in vulns_data:
            if not isinstance(item, dict):
                continue
            title = str(item.get("title") or "").strip() or "untitled"
            title_key = title.casefold()
            aliases = parse_aliases(item.get("aliases"))
            # Codex 若误填 identifier，并入别名
            raw_ident = item.get("identifier")
            if isinstance(raw_ident, str) and raw_ident.strip():
                aliases = parse_aliases([*aliases, raw_ident.strip()])

            if title_key in known_titles:
                skipped += 1
                continue
            if aliases and any(a.casefold() in known_alias_keys for a in aliases):
                skipped += 1
                continue

            vtype, severity = resolve_vuln_type_and_severity(item)
            raw_comp = item.get("component")
            component = normalize_component_label(
                raw_comp if isinstance(raw_comp, str) else None
            ) or fallback_comp
            identifier = f"CS-{job.id}-{seq:03d}"
            seq += 1
            vuln = Vulnerability(
                job_id=job.id,
                identifier=identifier,
                title=title,
                summary=item.get("summary"),
                component=component,
                vuln_type=vtype,
                severity=severity,
                source_url=item.get("source_url"),
                affected_versions=item.get("affected_versions"),
                aliases=dumps_aliases(aliases),
                status="target_ready",
            )
            db.add(vuln)
            db.flush()
            db.add(
                DockerEnv(
                    vulnerability_id=vuln.id,
                    status="external",
                    target_url=target_url,
                    compose_or_run_notes="闭源外部靶场：由用户提供，无本地 Docker 容器。",
                )
            )
            known_titles.add(title_key)
            for a in aliases:
                known_alias_keys.add(a.casefold())
            added += 1

        db.commit()
        job_total = (
            db.query(Vulnerability).filter(Vulnerability.job_id == job.id).count()
        )
        live_log.append(
            job.id,
            f"闭源 discover 入库：新增 {added} 条"
            + (f"，跳过重复 {skipped} 条" if skipped else "")
            + f"（本任务合计 {job_total} 条）",
            source="pipeline",
            level="INFO",
        )
        self._finish_phase_run(
            db,
            run,
            status="succeeded",
            exit_code=exit_code,
            session_id=session_id,
        )
        return True

    def _persist_discover_vulns(
        self,
        db: Session,
        job: ComponentJob,
        run: PhaseRun,
        vulns_data: list[dict[str, Any]],
        *,
        exit_code: int,
        session_id: str | None,
        default_component: str | None = None,
    ) -> bool:
        """按 CVE / 已有 identifier 去重追加。已入库漏洞只能由用户手动删除。"""
        known_idents: set[str] = set()
        known_cves: set[str] = set()
        for (ident,) in db.query(Vulnerability.identifier).all():
            text = (ident or "").strip()
            if text:
                known_idents.add(text.upper())
            cve = extract_cve_id(text)
            if cve:
                known_cves.add(cve)

        from ...vuln_types import resolve_vuln_type_and_severity

        fallback_comp = normalize_component_label(default_component or job.component or "")

        added = 0
        skipped = 0
        for item in vulns_data:
            if not isinstance(item, dict):
                continue
            raw_ident = str(item.get("identifier") or "UNKNOWN").strip() or "UNKNOWN"
            ident_key = raw_ident.upper()
            cve = extract_cve_id(raw_ident)
            if ident_key in known_idents or (cve and cve in known_cves):
                skipped += 1
                continue
            known_idents.add(ident_key)
            if cve:
                known_cves.add(cve)
            vtype, severity = resolve_vuln_type_and_severity(item)
            raw_comp = item.get("component")
            component = normalize_component_label(
                raw_comp if isinstance(raw_comp, str) else None
            ) or fallback_comp
            db.add(
                Vulnerability(
                    job_id=job.id,
                    identifier=raw_ident,
                    title=str(item.get("title") or item.get("identifier") or "untitled"),
                    summary=item.get("summary"),
                    component=component,
                    vuln_type=vtype,
                    severity=severity,
                    source_url=item.get("source_url"),
                    affected_versions=item.get("affected_versions"),
                    status="discovered",
                )
            )
            added += 1
        db.commit()
        job_total = (
            db.query(Vulnerability).filter(Vulnerability.job_id == job.id).count()
        )
        live_log.append(
            job.id,
            f"discover 入库：新增 {added} 条"
            + (f"，跳过已有 {skipped} 条" if skipped else "")
            + f"（本任务合计 {job_total} 条）",
            source="pipeline",
            level="INFO",
        )
        self._finish_phase_run(
            db,
            run,
            status="succeeded",
            exit_code=exit_code,
            session_id=session_id,
        )
        return True
