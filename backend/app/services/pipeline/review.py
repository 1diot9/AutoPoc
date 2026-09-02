"""PoC / nuclei 后置 Reviewer：门禁 completed。"""

from __future__ import annotations

import json
import threading
from typing import Any

from sqlalchemy.orm import Session, joinedload

from ...config import settings
from ...models import AppSettings, PhaseRun, SessionLocal, Vulnerability
from .. import paths
from ..codex_mcp import mcp_allowlist_for
from ..codex_runner import CodexResult, codex_runner, load_prompt
from ..live_log import live_log
from ..llm_settings import resolve_role_llm_from_db
from .util import first_json_from_result, load_json_file

# vuln.error 中的标记：打回次数用尽后标 failed（自动/跑分据此停止重试，勿改成 skipped）
REVIEW_EXHAUSTED_ERROR_MARK = "审核打回已达上限"


def is_review_exhausted_failure(status: str | None, error: str | None) -> bool:
    return str(status or "") == "failed" and REVIEW_EXHAUSTED_ERROR_MARK in str(
        error or ""
    )


class ReviewMixin:
    def _reviewer_limits(self, db: Session) -> tuple[bool, int]:
        row = db.query(AppSettings).first()
        from ..benchmark_context import effective_reviewer_enabled

        db_en = None if row is None else bool(getattr(row, "reviewer_enabled", True))
        enabled = effective_reviewer_enabled(db_en)
        max_rejects = 2 if row is None else int(getattr(row, "review_max_rejects", 2) or 2)
        return enabled, max(0, max_rejects)

    def _close_stale_review_runs(
        self, db: Session, vuln: Vulnerability, salvage_session: str | None
    ) -> None:
        self._close_stale_phase_runs(db, vuln, "review", salvage_session)

    def _phase_review(
        self,
        vuln_id: int,
        *,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        """
        审核 poc/nuclei 产物。
        返回 {ok, verdict: pass|reject|error, reasons}；达上限后由调用方标 failed。
        """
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
                return {"ok": False, "verdict": "error", "reasons": ["vuln not found"]}

            work = paths.poc_dir(vuln.job_id, vuln.id)
            nuclei = paths.nuclei_dir(vuln.job_id, vuln.id)
            exp = paths.exp_dir(vuln.job_id, vuln.id)
            report = paths.report_path(vuln.job_id, vuln.id)

            vuln.status = "pending_review"
            vuln.error = None
            db.commit()
            live_log.append_vuln(
                vuln.job_id,
                vuln.id,
                "开始 Reviewer 审核（poc / nuclei）",
                source="pipeline",
                level="INFO",
            )

            self._close_stale_review_runs(db, vuln, None)
            log = paths.phase_log_path(work, "review", 0)
            run = self._create_phase_run(
                db,
                phase="review",
                job_id=vuln.job_id,
                vulnerability_id=vuln.id,
                log_path=log,
            )
            log = paths.phase_log_path(work, "review", run.id)
            run.log_path = str(log)
            db.commit()
            run_id = run.id

            # 供 Reviewer 只读的上下文指针（不内联大文件）
            (work / "review_context.json").write_text(
                json.dumps(
                    {
                        "identifier": vuln.identifier,
                        "title": vuln.title,
                        "component": vuln.component,
                        "vuln_type": vuln.vuln_type,
                        "report_path": str(report),
                        "poc_dir": str(work),
                        "nuclei_dir": str(nuclei),
                        "exp_dir": str(exp),
                        "result_json": str(work / "result.json"),
                        "review_rounds_so_far": int(getattr(vuln, "review_rounds", 0) or 0),
                    },
                    indent=2,
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )

            # 清空旧结论，避免误读
            result_path = paths.review_result_path(work)
            if result_path.is_file():
                try:
                    result_path.unlink()
                except OSError:
                    pass

            prompt = (
                load_prompt("poc_review.md")
                + "\n\n## Context files\n"
                "Read `review_context.json`, `vuln.json`, `env.json`, `result.json`, "
                f"`{report.name}` (at `{report}`), PoC under this directory, "
                f"and nuclei under `{nuclei}`.\n"
                "Write `review_result.json` in this working directory when done.\n"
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
                timeout=settings.codex_timeout_review,
                log_path=log,
                session_id=None,
                job_id=vuln.job_id,
                vuln_id=vuln.id,
                stream_label=f"review:{vuln.identifier}",
                on_session=persist_session,
                cancel_event=cancel_event,
                llm=resolve_role_llm_from_db("reviewer"),
                mcp_allowlist=mcp_allowlist_for(phase="review"),
            )

            if result.cancelled or (cancel_event is not None and cancel_event.is_set()):
                vuln.status = "failed"
                vuln.error = "已取消（审核中断）"
                self._finish_phase_run(
                    db,
                    run,
                    status="cancelled",
                    exit_code=result.returncode,
                    session_id=result.session_id,
                    error=vuln.error,
                    **self._tokens_from_result(result),
                )
                db.commit()
                return {
                    "ok": False,
                    "verdict": "error",
                    "reasons": [vuln.error],
                    "cancelled": True,
                }

            meta = load_json_file(result_path) or {}
            if not meta:
                meta = first_json_from_result(result, "verdict", "decision", "pass")

            verdict = _normalize_verdict(meta)
            reasons = _normalize_reasons(meta)
            notes = str(meta.get("notes") or "").strip()

            if verdict == "pass":
                self._finish_phase_run(
                    db,
                    run,
                    status="succeeded",
                    exit_code=result.returncode,
                    session_id=result.session_id,
                    **self._tokens_from_result(result),
                )
                db.commit()
                live_log.append_vuln(
                    vuln.job_id,
                    vuln.id,
                    "Reviewer 通过",
                    source="pipeline",
                    level="INFO",
                )
                return {
                    "ok": True,
                    "verdict": "pass",
                    "reasons": reasons,
                    "notes": notes,
                }

            # reject 或无法解析 → 视为打回（由上层决定重跑或达上限后失败）
            if verdict != "reject":
                reasons = reasons or [
                    "审核未写出明确 verdict=pass|reject，按打回处理"
                ]
                verdict = "reject"

            feedback = _format_feedback(reasons, notes)
            paths.review_feedback_path(work).write_text(feedback, encoding="utf-8")
            # 也写一份规范 JSON，便于脚本读取
            result_path.write_text(
                json.dumps(
                    {
                        "verdict": "reject",
                        "reasons": reasons,
                        "notes": notes,
                    },
                    indent=2,
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )

            self._finish_phase_run(
                db,
                run,
                status="failed",
                exit_code=result.returncode,
                session_id=result.session_id,
                error="; ".join(reasons)[:500],
                **self._tokens_from_result(result),
            )
            db.commit()
            live_log.append_vuln(
                vuln.job_id,
                vuln.id,
                f"Reviewer 打回：{'; '.join(reasons)[:300]}",
                source="pipeline",
                level="WARNING",
            )
            return {
                "ok": False,
                "verdict": "reject",
                "reasons": reasons,
                "notes": notes,
            }


def _normalize_verdict(meta: dict[str, Any]) -> str:
    raw = str(
        meta.get("verdict")
        or meta.get("decision")
        or meta.get("result")
        or ""
    ).strip().lower()
    if raw in ("pass", "passed", "accept", "accepted", "ok", "approve", "approved"):
        return "pass"
    if raw in ("reject", "rejected", "fail", "failed", "deny", "denied"):
        return "reject"
    # 兼容 {"pass": true}
    if meta.get("pass") is True or meta.get("accepted") is True:
        return "pass"
    if meta.get("pass") is False or meta.get("accepted") is False:
        return "reject"
    return "unknown"


def _normalize_reasons(meta: dict[str, Any]) -> list[str]:
    reasons = meta.get("reasons") or meta.get("issues") or meta.get("problems")
    if isinstance(reasons, list):
        return [str(x).strip() for x in reasons if str(x).strip()]
    if isinstance(reasons, str) and reasons.strip():
        return [reasons.strip()]
    notes = str(meta.get("notes") or "").strip()
    return [notes] if notes else []


def _format_feedback(reasons: list[str], notes: str) -> str:
    lines = [
        "# Reviewer 打回理由",
        "",
        "Worker 须优先修复下列问题后重新提交产物（不要无视本文件）。",
        "",
        "## Reasons",
    ]
    if reasons:
        for r in reasons:
            lines.append(f"- {r}")
    else:
        lines.append("- （未给出具体条目，见 Notes）")
    lines.append("")
    if notes:
        lines.extend(["## Notes", notes, ""])
    lines.extend(
        [
            "## Required checks before re-submit",
            "- PoC 为通用 Python CLI（目标由参数传入，不写死容器/本机地址）",
            "- `-h` / README / 注释为中文；能真实复现并诚实写 result.json",
            "- nuclei 对授权靶场应 hit，matcher 不过宽；勿硬编码 host",
            "",
        ]
    )
    return "\n".join(lines)


def format_review_feedback_context(work) -> str:
    """注入 poc Worker 重跑 prompt。"""
    path = paths.review_feedback_path(work)
    if not path.is_file() or path.stat().st_size <= 0:
        return ""
    return (
        f"\n\n## Reviewer rejection feedback\n"
        f"A prior Reviewer rejected these artifacts. Read `{paths.REVIEW_FEEDBACK_NAME}` "
        f"and fix every listed issue before rewriting `result.json`.\n"
    )
