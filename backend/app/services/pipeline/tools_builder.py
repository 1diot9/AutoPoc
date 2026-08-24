"""Tools Builder：completed 后读 tmp/，创建或演进 data/tools/{tool_name}/。不降级 completed。"""

from __future__ import annotations

import json
import threading
from pathlib import Path

from sqlalchemy.orm import Session, joinedload

from ...config import ROOT_DIR, settings
from ...models import AppSettings, PhaseRun, SessionLocal, Vulnerability
from .. import ai_tools, paths
from ..codex_mcp import mcp_allowlist_for
from ..codex_runner import codex_runner, load_prompt
from ..live_log import live_log
from ..llm_settings import resolve_role_llm_from_db
from ..metrics import append_metric_event


class ToolsBuilderMixin:
    def _tools_builder_enabled(self, db: Session) -> bool:
        row = db.query(AppSettings).first()
        return bool(row and getattr(row, "tools_builder_enabled", False))

    def _phase_tools_builder(
        self,
        vuln_id: int,
        *,
        cancel_event: threading.Event | None = None,
        force: bool = False,
    ) -> bool:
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

            if not force and not self._tools_builder_enabled(db):
                live_log.append_vuln(
                    vuln.job_id,
                    vuln.id,
                    "Tools Builder 未启用（设置 tools_builder_enabled）",
                    source="pipeline",
                    level="INFO",
                )
                return False

            prior_status = vuln.status
            job_id = vuln.job_id
            identifier = vuln.identifier

            if prior_status != "completed" and not force:
                live_log.append_vuln(
                    job_id,
                    vuln.id,
                    f"Tools Builder 跳过：状态非 completed（{prior_status}）",
                    source="pipeline",
                    level="WARNING",
                )
                return False

            if not force and not ai_tools.tmp_has_content(job_id, vuln.id):
                live_log.append_vuln(
                    job_id,
                    vuln.id,
                    "Tools Builder 跳过：tmp/ 无 scratch 文件",
                    source="pipeline",
                    level="INFO",
                )
                return False

            self._close_stale_phase_runs(db, vuln, "tools_builder", None)
            live_log.append_vuln(
                job_id,
                vuln.id,
                "开始 Tools Builder 阶段",
                source="pipeline",
                level="INFO",
            )

            work = paths.tools_builder_dir(job_id, vuln.id)
            tmp = paths.tmp_dir(job_id, vuln.id)
            ai_root = paths.ai_tools_dir()
            log = paths.phase_log_path(work, "tools_builder", 0)
            run = self._create_phase_run(
                db,
                phase="tools_builder",
                job_id=job_id,
                vulnerability_id=vuln.id,
                log_path=log,
            )
            log = paths.phase_log_path(work, "tools_builder", run.id)
            run.log_path = str(log)
            db.commit()
            run_id = run.id

            input_payload = {
                "vuln_id": vuln.id,
                "identifier": identifier,
                "component": vuln.component,
                "vuln_type": vuln.vuln_type,
                "tmp_dir": str(tmp),
                "tmp_files": ai_tools.list_tmp_files(job_id, vuln.id),
                "ai_tools_root": str(ai_root),
                "manual_tools_root": str(ROOT_DIR / "tools"),
                "manual_tools": ai_tools.list_manual_tools(),
                "ai_tools": ai_tools.list_ai_tools(),
            }
            (work / "input.json").write_text(
                json.dumps(input_payload, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
            decision_path = work / "decision.json"
            if decision_path.is_file():
                try:
                    decision_path.unlink()
                except OSError:
                    pass

            prompt = (
                load_prompt("tools_builder.md")
                + "\n\n## Context files\n"
                f"- Working directory (cwd): `{work}`\n"
                f"- Read `input.json` for tmp listing and catalogs.\n"
                f"- Scratch/tmp absolute path: `{tmp}`\n"
                f"- AI tools root (write only here): `{ai_root}/{{tool_name}}/`\n"
                f"- Manual tools root (read-only): `{ROOT_DIR / 'tools'}`\n"
                "Write `decision.json` in this cwd when done.\n"
                + ai_tools.format_tools_catalog_for_prompt()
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
                stream_label=f"tools_builder:{identifier}",
                on_session=persist_session,
                cancel_event=cancel_event,
                llm=resolve_role_llm_from_db("tools_builder"),
                mcp_allowlist=mcp_allowlist_for(phase="tools_builder"),
            )

            ok, detail = self._finalize_tools_builder_decision(
                work, ai_root=ai_root, vuln_id=vuln.id
            )

            with SessionLocal() as db2:
                run2 = db2.get(PhaseRun, run_id)
                vuln2 = db2.get(Vulnerability, vuln_id)
                token_fields = self._tokens_from_result(result)
                if run2:
                    self._finish_phase_run(
                        db2,
                        run2,
                        status="succeeded" if ok else "failed",
                        exit_code=result.returncode,
                        session_id=result.session_id,
                        error=None if ok else detail,
                        **token_fields,
                    )
                if vuln2 and prior_status == "completed":
                    vuln2.status = "completed"
                db2.commit()

            append_metric_event(
                {
                    "event": "tools_builder_done",
                    "vuln_id": vuln_id,
                    "job_id": job_id,
                    "identifier": identifier,
                    "ok": ok,
                    "detail": detail,
                    "tokens_input": token_fields.get("tokens_input") or 0,
                    "tokens_output": token_fields.get("tokens_output") or 0,
                    "tokens_cached": token_fields.get("tokens_cached") or 0,
                    "tokens_total": token_fields.get("tokens_total") or 0,
                }
            )
            tok_total = int(token_fields.get("tokens_total") or 0)
            live_log.append_vuln(
                job_id,
                vuln_id,
                f"Tools Builder {'完成' if ok else '未通过'}：{detail}"
                + (f"（tokens={tok_total}）" if tok_total else ""),
                source="pipeline",
                level="INFO" if ok else "WARNING",
            )
            return ok

    def _finalize_tools_builder_decision(
        self,
        work: Path,
        *,
        ai_root: Path,
        vuln_id: int,
    ) -> tuple[bool, str]:
        decision_path = work / "decision.json"
        if not decision_path.is_file():
            return False, "缺少 decision.json"
        try:
            decision = json.loads(decision_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return False, f"decision.json 无效: {exc}"
        if not isinstance(decision, dict):
            return False, "decision.json 须为对象"

        action = str(decision.get("action") or "").strip().lower()
        if action not in ("create", "update", "skip"):
            return False, f"未知 action: {action or '(empty)'}"
        if action == "skip":
            rationale = str(decision.get("rationale") or "skip").strip()
            return True, f"skip — {rationale[:200]}"

        tool_name = ai_tools.normalize_tool_name(str(decision.get("tool_name") or ""))
        if not tool_name:
            return False, "create/update 需要有效 tool_name"

        tool_dir = ai_root / tool_name
        if not tool_dir.is_dir():
            return False, f"未找到工具目录 data/tools/{tool_name}/"

        try:
            tool_dir.resolve().relative_to(ai_root.resolve())
        except ValueError:
            return False, "工具目录必须位于 data/tools/ 下"

        manual_root = (ROOT_DIR / "tools").resolve()
        for p in tool_dir.rglob("*"):
            if not p.is_file():
                continue
            try:
                p.resolve().relative_to(manual_root)
                return False, "禁止写入仓库 tools/"
            except ValueError:
                pass

        meta_path = tool_dir / "meta.json"
        if not meta_path.is_file():
            return False, "缺少 meta.json"
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return False, f"meta.json 无效: {exc}"
        if not isinstance(meta, dict):
            return False, "meta.json 须为对象"
        meta["name"] = tool_name
        meta["provenance"] = "ai"
        if not str(meta.get("entry") or "").strip():
            meta["entry"] = "src/main.py"
        meta_path.write_text(
            json.dumps(meta, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

        try:
            ai_tools.upsert_catalog_from_meta(meta, vuln_id=vuln_id)
        except ValueError as exc:
            return False, str(exc)

        errors = ai_tools.validate_ai_tool_dir(tool_name)
        if errors:
            return False, "; ".join(errors)

        rationale = str(decision.get("rationale") or "").strip()
        return True, f"{action} `{tool_name}` — {rationale[:200]}"
