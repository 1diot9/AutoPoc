from __future__ import annotations

import json
import os
import threading
from typing import Any

from sqlalchemy.orm import Session, joinedload

from ...config import ROOT_DIR, settings
from ...models import AppSettings, Artifact, PhaseRun, SessionLocal, Vulnerability
from .. import paths, poc_memory
from ..aliases import parse_aliases
from ..codex_runner import CodexResult, codex_runner, load_prompt
from ..live_log import live_log
from ..llm_settings import resolve_role_llm_from_db
from ..metrics import record_vuln_outcome
from ..poc_observer import PocObserverConfig
from .review import format_review_feedback_context
from .util import (
    OPENSOURCE_POC_REQUIRES_DOCKER_MSG,
    assess_poc_progress,
    commentary_loop_error_text,
    ensure_failure_reason,
    first_json_from_result,
    format_failure_reason_context,
    format_poc_progress_context,
    format_resume_instruction,
    has_docker_lab,
    load_poc_result_meta,
    phase_exit_code,
    poc_has_prior_work,
    poc_incomplete_reason,
    poc_is_completed,
    poc_resume_prompt_file,
)


class PocMixin:
    @staticmethod
    def _link_closed_docs(work, job_id: int) -> None:
        """在 poc 工作目录放入 docs 相对符号链接，便于 Codex 读取用户文档。"""
        docs_src = paths.docs_dir(job_id)
        link = work / "docs"
        if link.exists() or link.is_symlink():
            return
        try:
            os.symlink(os.path.relpath(docs_src, work), link, target_is_directory=True)
        except OSError:
            # 回退：写一个指针文件
            (work / "docs_path.txt").write_text(
                str(docs_src.resolve()), encoding="utf-8"
            )

    def _close_stale_poc_runs(
        self, db: Session, vuln: Vulnerability, salvage_session: str | None
    ) -> None:
        self._close_stale_phase_runs(db, vuln, "poc", salvage_session)

    def _phase_poc(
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
                    joinedload(Vulnerability.docker_env),
                    joinedload(Vulnerability.phase_runs),
                    joinedload(Vulnerability.artifact),
                )
                .filter(Vulnerability.id == vuln_id)
                .first()
            )
            if not vuln:
                return False

            is_closed = bool(vuln.job and vuln.job.mode == "closed_source")
            if not is_closed and not has_docker_lab(vuln.docker_env):
                msg = OPENSOURCE_POC_REQUIRES_DOCKER_MSG
                live_log.append_vuln(
                    vuln.job_id,
                    vuln.id,
                    msg,
                    source="pipeline",
                    level="ERROR",
                )
                vuln.status = "failed"
                vuln.error = msg
                db.commit()
                return False

            prior_session = self.find_poc_session(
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
                    "请求接续但无可用 Codex session，改为全新编写",
                    source="pipeline",
                    level="WARNING",
                )
                use_resume = False

            self._close_stale_poc_runs(db, vuln, prior_session)

            vuln.status = "poc_running"
            vuln.error = None
            db.commit()
            mode_label = "接续" if use_resume and session_id else "全新"
            live_log.append_vuln(
                vuln.job_id,
                vuln.id,
                f"开始 poc 阶段（{mode_label}）"
                + (f" session={session_id}" if session_id else ""),
                source="pipeline",
                level="INFO",
            )

            work = paths.poc_dir(vuln.job_id, vuln.id)
            nuclei = paths.nuclei_dir(vuln.job_id, vuln.id)
            exp = paths.exp_dir(vuln.job_id, vuln.id)
            report = paths.report_path(vuln.job_id, vuln.id)
            tmp = paths.tmp_dir(vuln.job_id, vuln.id)
            log = paths.phase_log_path(work, "poc", 0)
            run = self._create_phase_run(
                db,
                phase="poc",
                job_id=vuln.job_id,
                vulnerability_id=vuln.id,
                log_path=log,
            )
            log = paths.phase_log_path(work, "poc", run.id)
            run.log_path = str(log)
            if session_id:
                run.codex_session = session_id
            db.commit()
            run_id = run.id

            env_meta = {}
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
                        "component": vuln.component or vuln.job.component,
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

            if is_closed:
                self._link_closed_docs(work, vuln.job_id)

            failure_ctx = format_failure_reason_context(work)
            review_ctx = format_review_feedback_context(work)
            progress = assess_poc_progress(work, report, nuclei, exp)
            is_session_resume = bool(use_resume and session_id)

            memory_ctx = ""
            memory_write_ctx = ""
            component_label = vuln.component or (
                vuln.job.component if vuln.job else None
            )
            should_write_memory = False
            memory_write_reason: str | None = None
            with SessionLocal() as mdb:
                limits_row = mdb.query(AppSettings).first()
                from ..benchmark_context import effective_poc_memory_enabled

                db_mem = (
                    None
                    if limits_row is None
                    else bool(getattr(limits_row, "poc_memory_enabled", True))
                )
                mem_on = effective_poc_memory_enabled(db_mem)
                should_write_memory, memory_write_reason = (
                    poc_memory.should_write_poc_memory(
                        work,
                        vuln_id=vuln.id,
                        db=mdb,
                        include_run_id=run_id,
                    )
                )
            if mem_on:
                memory_link = poc_memory.link_component_memory(work, component_label)
                memory_ctx = poc_memory.format_memory_catalog_context(
                    component_label,
                    runtime=env_meta.get("runtime") if isinstance(env_meta, dict) else None,
                    vuln_type=vuln.vuln_type,
                    affected_versions=vuln.affected_versions,
                    work=work,
                )
                selected_memory = poc_memory.select_entries(
                    component_label,
                    runtime=env_meta.get("runtime") if isinstance(env_meta, dict) else None,
                    vuln_type=vuln.vuln_type,
                    affected_versions=vuln.affected_versions,
                )
                live_log.append_vuln(
                    vuln.job_id,
                    vuln.id,
                    (
                        f"注入已筛选 poc memory（component={component_label or '?'}，"
                        f"条目 {len(selected_memory)} 篇）"
                        if memory_link
                        else "未注入 poc memory（组件无法识别或符号链接不可用）"
                    ),
                    source="pipeline",
                    level="INFO",
                )
                if should_write_memory:
                    memory_write_ctx = poc_memory.format_memory_write_instruction(
                        component_label
                    )
                    if memory_write_reason == "wall_time":
                        reason_msg = (
                            f"累计 PoC 墙钟已达 "
                            f"{poc_memory.POC_MEMORY_MIN_WALL_SECONDS}s"
                            "（含中断/停止/接续各段）：成功收尾时将要求生成组件复现记忆候选，"
                            "仅 Reviewer 正常通过后发布"
                        )
                    else:
                        reason_msg = (
                            "检测到曾失败记录：成功收尾时将要求生成组件复现记忆候选，"
                            "仅 Reviewer 正常通过后发布"
                        )
                    live_log.append_vuln(
                        vuln.job_id,
                        vuln.id,
                        reason_msg,
                        source="pipeline",
                        level="INFO",
                    )

            # 接续，或新开但磁盘已有产物/失败记录 / 审核打回：按完成度注入 focus 提示词
            use_focus_prompt = (
                is_session_resume
                or poc_has_prior_work(progress, work)
                or bool(review_ctx)
            )
            if use_focus_prompt:
                focus_prompt = poc_resume_prompt_file(progress, closed=is_closed)
                progress_ctx = format_poc_progress_context(
                    progress, fresh_session=not is_session_resume
                )
                prompt = (
                    load_prompt(focus_prompt)
                    + progress_ctx
                    + "\n\n## Context files\nRead `vuln.json` and `env.json` if needed."
                    + f"\nContinue writing report to `{report}`, nuclei under `{nuclei}`."
                    + f"\nScratch/temp files → `{tmp}` (relative `../tmp/` from this cwd).\n"
                    + failure_ctx
                    + review_ctx
                    + memory_ctx
                    + memory_write_ctx
                    + format_resume_instruction(instruction)
                )
                focus = progress.get("focus") or "artifacts"
                missing = progress.get("missing_artifacts") or []
                missing_hint = f"缺少={','.join(missing)}" if missing else "产物齐全"
                if is_session_resume:
                    msg = (
                        f"接续 Codex POC session={session_id} "
                        f"focus={focus}（{focus_prompt}；{missing_hint}；"
                        f"repro={progress.get('reproduction_result')}；"
                        f"nuclei={progress.get('nuclei_result')}）"
                    )
                else:
                    msg = (
                        f"新开 Codex POC（按完成度 focus={focus}；{focus_prompt}；"
                        f"{missing_hint}；"
                        f"repro={progress.get('reproduction_result')}；"
                        f"nuclei={progress.get('nuclei_result')}）"
                    )
                if (instruction or "").strip():
                    msg += f"（用户指令：{(instruction or '').strip()[:200]}）"
                live_log.append_vuln(
                    vuln.job_id,
                    vuln.id,
                    msg,
                    source="codex",
                    level="INFO",
                )
            else:
                main_prompt = "poc_closed.md" if is_closed else "poc.md"
                prompt = (
                    load_prompt(main_prompt)
                    + "\n\n## Context files\nRead `vuln.json` and `env.json` "
                    "(JSON already on disk; do not expect them inline)."
                    + f"\nWrite report to `{report}`, nuclei templates under `{nuclei}`."
                    + f"\nScratch/temp files → `{tmp}` (relative `../tmp/` from this cwd).\n"
                    + failure_ctx
                    + review_ctx
                    + memory_ctx
                    + memory_write_ctx
                )
                live_log.append_vuln(
                    vuln.job_id,
                    vuln.id,
                    "启动 Codex POC（闭源外部靶场）" if is_closed else "启动 Codex POC",
                    source="codex",
                    level="INFO",
                )

            java_tools = ROOT_DIR / "tools" / "java"
            if java_tools.is_dir():
                prompt += (
                    f"\nHost-side Java reproduction tools directory: `{java_tools}` "
                    "(prefer `JNDIInject-*.jar` for JNDI/LDAP; see prompt `tools/java` section).\n"
                )
            from .. import ai_tools

            prompt += "\n" + ai_tools.format_tools_catalog_for_prompt()

            conclude_name = "poc_closed_conclude.md" if is_closed else "poc_conclude.md"
            conclude_prompt = (
                load_prompt(conclude_name)
                + f"\n\nReport path hint: `{report}`; nuclei dir: `{nuclei}`.\n"
            )
            # conclude 可能在墙钟跨过阈值后强制触发；写指令预挂到 conclude，
            # 真正采纳仍由 prepare 侧按 should_write 门禁。
            if mem_on and component_label:
                conclude_write = poc_memory.format_memory_write_instruction(
                    component_label
                )
                if conclude_write:
                    conclude_prompt += conclude_write
            elif memory_write_ctx:
                conclude_prompt += memory_write_ctx

            def persist_session(sid: str) -> None:
                with SessionLocal() as sdb:
                    prow = sdb.get(PhaseRun, run_id)
                    if prow and not prow.codex_session:
                        prow.codex_session = sid
                        sdb.commit()

            def needs_conclude(r: CodexResult) -> bool:
                if getattr(r, "loop_aborted", False):
                    return True
                if getattr(r, "observer_aborted", False):
                    return False
                if getattr(r, "user_aborted", False):
                    return False
                meta = load_poc_result_meta(work)
                if poc_is_completed(work, report, nuclei, exp, meta):
                    # 产物已齐但尚未写候选，且累计墙钟/曾失败已达门槛 → 强制 conclude 补写 Memory
                    if (
                        mem_on
                        and component_label
                        and not (work / poc_memory.CANDIDATE_FILE_NAME).is_file()
                    ):
                        with SessionLocal() as cdb:
                            write_now, _ = poc_memory.should_write_poc_memory(
                                work,
                                vuln_id=vuln.id,
                                db=cdb,
                                include_run_id=run_id,
                            )
                        if write_now:
                            return True
                    return False
                # 未达 completed 条件时尽量收尾补齐产物
                return bool(r.session_id)

            settings_row = db.query(AppSettings).first()
            progress_for_observer = assess_poc_progress(work, report, nuclei, exp)
            focus = str(progress_for_observer.get("focus") or "artifacts")
            goal_summary = (
                "PoC phase goals: Chinese report.md; generic Python PoC; "
                "nuclei/*.yaml; result.json with "
                "reproduction_result=success and nuclei_result=hit. "
                f"Current focus={focus}. "
                + (
                    "Closed-source: external target only; no docker lab rebuild."
                    if is_closed
                    else "Open-source: use local Docker lab in env.json for self-test only."
                )
            )
            observer_cfg: PocObserverConfig | None = None
            from ..benchmark_context import effective_poc_observer_enabled

            db_obs = (
                None
                if settings_row is None
                else bool(getattr(settings_row, "poc_observer_enabled", True))
            )
            if effective_poc_observer_enabled(db_obs):
                window = int(
                    getattr(settings_row, "poc_observer_window_turns", 6)
                    if settings_row
                    else 6
                )
                max_intr = int(
                    getattr(settings_row, "poc_observer_max_interrupts", 2)
                    if settings_row
                    else 2
                )
                cooldown = int(
                    getattr(settings_row, "poc_observer_cooldown_turns", 2)
                    if settings_row
                    else 2
                )
                observer_cfg = PocObserverConfig(
                    enabled=True,
                    window_turns=max(1, min(30, window)),
                    max_interrupts=max(0, min(10, max_intr)),
                    cooldown_turns=max(0, min(20, cooldown)),
                    goal_summary=goal_summary,
                    focus=focus,
                    closed_source=is_closed,
                    work_dir=work,
                    report_path=report,
                    nuclei_path=nuclei,
                    exp_path=exp,
                )
                live_log.append_vuln(
                    vuln.job_id,
                    vuln.id,
                    (
                        "PoC Observer 已启用"
                        f"（window={observer_cfg.window_turns}, "
                        f"max_interrupts={observer_cfg.max_interrupts}, "
                        f"cooldown={observer_cfg.cooldown_turns}, focus={focus}）"
                    ),
                    source="pipeline",
                    level="INFO",
                )

            result = codex_runner.run(
                prompt,
                cwd=work,
                timeout=settings.codex_timeout_poc,
                log_path=log,
                session_id=session_id if use_resume else None,
                job_id=vuln.job_id,
                vuln_id=vuln.id,
                stream_label=f"poc:{vuln.identifier}",
                on_session=persist_session,
                conclude_prompt=conclude_prompt,
                conclude_timeout=settings.codex_timeout_conclude,
                needs_conclude=needs_conclude,
                cancel_event=cancel_event,
                observer=observer_cfg,
                llm=resolve_role_llm_from_db("worker"),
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

            # 容错：poc/result.json 或漏洞根目录 result.json
            result_meta: dict[str, Any] = load_poc_result_meta(work)
            if not result_meta:
                result_meta = first_json_from_result(result, "reproduction_result")

            artifact = vuln.artifact
            if artifact is None:
                artifact = Artifact(vulnerability_id=vuln.id)
                db.add(artifact)

            artifact.report_path = str(report) if report.exists() else result_meta.get("report_path")
            artifact.poc_path = str(work)
            artifact.nuclei_path = str(nuclei) if nuclei.exists() else result_meta.get("nuclei_path")
            artifact.exp_path = (
                str(exp)
                if exp.exists() and any(exp.iterdir())
                else result_meta.get("exp_path")
            )
            artifact.reproduction_result = str(
                result_meta.get("reproduction_result") or "unknown"
            )
            artifact.nuclei_result = result_meta.get("nuclei_result")
            artifact.nuclei_output = result_meta.get("nuclei_output")
            artifact.notes = result_meta.get("notes")

            # completed：核心 report/poc/nuclei + 复现 success + nuclei hit（Enten 可选）
            # 优先认磁盘 result.json（路径容错）；聊天抽到的字段不能单独算完成
            disk_meta = load_poc_result_meta(work)
            complete = poc_is_completed(work, report, nuclei, exp, disk_meta)
            stderr_hint = result.stderr_tail()

            if complete:
                # 以磁盘 result.json 为准回写结果字段
                artifact.reproduction_result = str(
                    disk_meta.get("reproduction_result") or artifact.reproduction_result
                )
                if disk_meta.get("nuclei_result") is not None:
                    artifact.nuclei_result = disk_meta.get("nuclei_result")
                if disk_meta.get("nuclei_output") is not None:
                    artifact.nuclei_output = disk_meta.get("nuclei_output")
                if disk_meta.get("notes") is not None:
                    artifact.notes = disk_meta.get("notes")
                run_status = "succeeded" if result.returncode == 0 else "succeeded_with_warnings"
                if result.returncode != 0:
                    extra = f"[autopoc] exit={result.returncode}; suite complete"
                    artifact.notes = (
                        f"{artifact.notes}\n{extra}" if artifact.notes else extra
                    )
                # 「曾失败 / 累计墙钟达标 → 最终成功」时检查本轮 Memory 候选；
                # 发布必须等待 Reviewer 正常通过。
                with SessionLocal() as pdb:
                    write_now, _ = poc_memory.should_write_poc_memory(
                        work,
                        vuln_id=vuln.id,
                        db=pdb,
                        include_run_id=run_id,
                    )
                self._prepare_poc_memory_candidate(
                    work,
                    vuln=vuln,
                    success=True,
                    phase_run_id=run_id,
                    should_write=write_now,
                )
                self._finish_phase_run(
                    db,
                    run,
                    status=run_status,
                    exit_code=result.returncode,
                    session_id=result.session_id or session_id,
                    **self._tokens_from_result(result),
                )
                db.commit()
                # Worker 产物齐备 → Reviewer 门禁（可在设置中关闭）
                return self._finalize_poc_with_review(
                    vuln_id,
                    cancel_event=cancel_event,
                )

            reason = poc_incomplete_reason(work, report, nuclei, exp, disk_meta or result_meta)
            vuln.status = "failed"
            vuln.error = reason or (
                result_meta.get("notes")
                or stderr_hint
                or f"poc phase failed (exit {result.returncode})"
            )
            if result.loop_aborted:
                vuln.error = commentary_loop_error_text(result, base=vuln.error)
            ensure_failure_reason(
                work,
                phase="poc",
                summary=vuln.error,
                extra=stderr_hint or None,
            )
            self._finish_phase_run(
                db,
                run,
                status="failed",
                exit_code=phase_exit_code(result),
                session_id=result.session_id or session_id,
                error=vuln.error,
                **self._tokens_from_result(result),
            )
            db.commit()
            return False

    def _cohort_label(self, db: Session) -> str:
        row = db.query(AppSettings).first()
        if row is None:
            return "baseline"
        return str(getattr(row, "metrics_cohort", None) or "baseline").strip() or "baseline"

    def _prepare_poc_memory_candidate(
        self,
        work,
        *,
        vuln: Vulnerability,
        success: bool,
        phase_run_id: int,
        should_write: bool = False,
    ) -> None:
        """仅检查本轮候选；共享 Memory 由 Reviewer pass 后的 completed 分支发布。"""
        if not success or not should_write:
            return
        with SessionLocal() as db:
            row = db.query(AppSettings).first()
            from ..benchmark_context import effective_poc_memory_enabled

            db_mem = (
                None
                if row is None
                else bool(getattr(row, "poc_memory_enabled", True))
            )
            enabled = effective_poc_memory_enabled(db_mem)
        if not enabled:
            return
        component = vuln.component or (
            vuln.job.component if getattr(vuln, "job", None) else None
        )
        try:
            result = poc_memory.prepare_candidate_after_success(
                work, component=component, phase_run_id=phase_run_id
            )
        except Exception as exc:  # noqa: BLE001
            live_log.append_vuln(
                vuln.job_id,
                vuln.id,
                f"poc memory 候选检查失败：{exc}",
                source="pipeline",
                level="WARNING",
            )
            return
        if not result:
            live_log.append_vuln(
                vuln.job_id,
                vuln.id,
                "已达 Memory 写入条件，但未产生组件复现记忆候选",
                source="pipeline",
                level="DEBUG",
            )
            return
        action = str(result.get("action") or "")
        if action != "candidate_ready":
            live_log.append_vuln(
                vuln.job_id,
                vuln.id,
                f"poc memory 候选未采纳：{result.get('reason') or '格式不合规'}",
                source="pipeline",
                level="WARNING",
            )
            return
        live_log.append_vuln(
            vuln.job_id,
            vuln.id,
            f"poc memory 候选已就绪：{result.get('candidate')}（等待 Reviewer 正常通过）",
            source="pipeline",
            level="INFO",
        )

    def _mark_poc_completed(
        self,
        vuln_id: int,
        *,
        forced: bool = False,
        review_notes: str | None = None,
        reviewed: bool = True,
    ) -> bool:
        with SessionLocal() as db:
            vuln = db.get(Vulnerability, vuln_id)
            if not vuln:
                return False
            vuln.status = "completed"
            vuln.error = None
            vuln.review_forced_pass = bool(forced)
            if forced:
                live_log.append_vuln(
                    vuln.job_id,
                    vuln.id,
                    "Reviewer 已达最大打回次数，强制标记 completed",
                    source="pipeline",
                    level="WARNING",
                )
            work = paths.poc_dir(vuln.job_id, vuln.id)
            removed = paths.clear_vuln_failure_reasons(vuln.job_id, vuln.id)
            cleared = paths.clear_review_artifacts(work)
            if removed or cleared:
                live_log.append_vuln(
                    vuln.job_id,
                    vuln.id,
                    "已清理："
                    + ", ".join([*(removed or []), *(cleared or [])])
                    + "（completed）",
                    source="pipeline",
                    level="INFO",
                )
            if review_notes and vuln.artifact:
                extra = f"[review] {review_notes}"
                vuln.artifact.notes = (
                    f"{vuln.artifact.notes}\n{extra}" if vuln.artifact.notes else extra
                )
            if reviewed and not forced:
                memory_result = self._publish_poc_memory_after_review(
                    db, vuln=vuln, work=work
                )
                if memory_result:
                    action = str(memory_result.get("action") or "")
                    if action == "published":
                        docs = ", ".join(memory_result.get("docs") or []) or "?"
                        live_log.append_vuln(
                            vuln.job_id,
                            vuln.id,
                            f"Reviewer 通过后发布 poc memory：{docs}",
                            source="pipeline",
                            level="INFO",
                        )
                    elif action == "candidate_skipped":
                        live_log.append_vuln(
                            vuln.job_id,
                            vuln.id,
                            f"poc memory 候选未发布：{memory_result.get('reason') or '格式不合规'}",
                            source="pipeline",
                            level="WARNING",
                        )
            cohort = self._cohort_label(db)
            record_vuln_outcome(
                db,
                vuln,
                event="completed",
                cohort=cohort,
                extra={"forced": forced, "reviewed": reviewed},
            )
            if reviewed:
                if forced:
                    record_vuln_outcome(
                        db,
                        vuln,
                        event="review_forced_pass",
                        cohort=cohort,
                    )
                else:
                    record_vuln_outcome(
                        db,
                        vuln,
                        event="review_pass",
                        cohort=cohort,
                    )
            db.commit()
            return True

    def _publish_poc_memory_after_review(
        self, db: Session, *, vuln: Vulnerability, work
    ) -> dict[str, Any] | None:
        """Reviewer 正常通过后才允许将本轮候选发布为跨漏洞条目。"""
        row = db.query(AppSettings).first()
        from ..benchmark_context import effective_poc_memory_enabled

        db_mem = (
            None
            if row is None
            else bool(getattr(row, "poc_memory_enabled", True))
        )
        if not effective_poc_memory_enabled(db_mem):
            return None
        component = vuln.component or (
            vuln.job.component if getattr(vuln, "job", None) else None
        )
        try:
            env_meta = json.loads((work / "env.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            env_meta = {}
        latest_run = (
            db.query(PhaseRun)
            .filter(
                PhaseRun.vulnerability_id == vuln.id,
                PhaseRun.phase == "poc",
                PhaseRun.status.in_(("succeeded", "succeeded_with_warnings")),
            )
            .order_by(PhaseRun.id.desc())
            .first()
        )
        try:
            return poc_memory.publish_candidate_after_review(
                work,
                component=component,
                identifier=vuln.identifier,
                vulnerability_id=vuln.id,
                phase_run_id=latest_run.id if latest_run else None,
                runtime=str(env_meta.get("runtime") or "") or None,
                vuln_type=vuln.vuln_type,
            )
        except Exception as exc:  # noqa: BLE001
            live_log.append_vuln(
                vuln.job_id,
                vuln.id,
                f"Reviewer 通过后的 poc memory 发布失败：{exc}",
                source="pipeline",
                level="WARNING",
            )
            return None

    def _finalize_poc_with_review(
        self,
        vuln_id: int,
        *,
        cancel_event: threading.Event | None = None,
    ) -> bool:
        """产物齐备后走 Reviewer；关闭审核时直接 completed。"""
        with SessionLocal() as db:
            enabled, max_rejects = self._reviewer_limits(db)
            vuln = db.get(Vulnerability, vuln_id)
            if not vuln:
                return False
            rounds = int(getattr(vuln, "review_rounds", 0) or 0)
            cohort = self._cohort_label(db)

        if not enabled:
            return self._mark_poc_completed(vuln_id, forced=False, reviewed=False)

        job_id = int(vuln.job_id)
        # 已达最大打回次数：本轮 Worker 再次交卷则直接强通，不再审核
        if rounds >= max_rejects:
            live_log.append_vuln(
                job_id,
                vuln_id,
                f"审核打回已达上限（{rounds}/{max_rejects}），跳过 Reviewer 强制通过",
                source="pipeline",
                level="WARNING",
            )
            return self._mark_poc_completed(vuln_id, forced=True)

        review = self._phase_review(vuln_id, cancel_event=cancel_event)
        if review.get("cancelled"):
            return False
        if review.get("verdict") == "pass":
            return self._mark_poc_completed(
                vuln_id,
                forced=False,
                review_notes=str(review.get("notes") or "") or None,
            )

        # reject
        with SessionLocal() as db:
            vuln = db.get(Vulnerability, vuln_id)
            if not vuln:
                return False
            vuln.review_rounds = rounds + 1
            reasons = review.get("reasons") or ["审核未通过"]
            reason_text = "; ".join(str(r) for r in reasons)[:800]
            if vuln.review_rounds >= max_rejects:
                # 本轮打回已用尽额度：直接强通（不再要求 Worker 再跑一轮）
                record_vuln_outcome(
                    db,
                    vuln,
                    event="review_reject",
                    cohort=cohort,
                    extra={"reasons": reasons, "will_force": True},
                )
                db.commit()
                live_log.append_vuln(
                    vuln.job_id,
                    vuln.id,
                    f"Reviewer 第 {vuln.review_rounds} 次打回已达上限，强制通过",
                    source="pipeline",
                    level="WARNING",
                )
                return self._mark_poc_completed(
                    vuln_id,
                    forced=True,
                    review_notes=reason_text,
                )

            vuln.status = "review_rejected"
            vuln.error = f"审核打回（{vuln.review_rounds}/{max_rejects}）：{reason_text}"
            record_vuln_outcome(
                db,
                vuln,
                event="review_reject",
                cohort=cohort,
                extra={"reasons": reasons},
            )
            db.commit()
            live_log.append_vuln(
                vuln.job_id,
                vuln.id,
                f"状态 → review_rejected（{vuln.review_rounds}/{max_rejects}）",
                source="pipeline",
                level="WARNING",
            )
            return False
