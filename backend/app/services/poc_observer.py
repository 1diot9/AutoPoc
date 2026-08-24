"""PoC-phase Observer: rule filter → async LLM confirm → interrupt only on drift."""

from __future__ import annotations

import json
import re
import threading
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import httpx

_WS_RE = re.compile(r"\s+")
_TARGET_PATH_HINTS = (
    "report.md",
    "/poc/",
    "\\poc\\",
    "nuclei/",
    "nuclei\\",
    "/exp/",
    "\\exp\\",
    "result.json",
)
_DOCKER_CMD_HINTS = (
    "docker ",
    "docker-compose",
    "compose ",
    "dockerfile",
)
_FAIL_EXIT_THRESHOLD = 3
_CMD_FP_WIDTH = 80


def _norm(text: str, *, width: int = 120) -> str:
    return _WS_RE.sub(" ", (text or "").strip().lower())[:width]


def _is_target_path(path: str) -> bool:
    p = (path or "").replace("\\", "/").lower()
    if not p:
        return False
    base = p.rsplit("/", 1)[-1]
    if base in ("report.md", "result.json"):
        return True
    if "/nuclei/" in f"/{p}" or p.endswith(".yaml") or p.endswith(".yml"):
        if "nuclei" in p or p.endswith(".yaml"):
            return True
    if p.endswith(".py") and ("/poc" in f"/{p}" or p.startswith("poc")):
        return True
    if "/exp/" in f"/{p}" and (p.endswith(".go") or p.endswith(".yml")):
        return True
    for hint in _TARGET_PATH_HINTS:
        if hint.replace("\\", "/") in p:
            return True
    return False


def _cmd_fingerprint(command: str) -> str:
    return _norm(command, width=_CMD_FP_WIDTH)


@dataclass
class TurnSummary:
    agent_text: str = ""
    commands: list[dict[str, Any]] = field(default_factory=list)
    file_paths: list[str] = field(default_factory=list)
    mcp_tools: list[str] = field(default_factory=list)

    def brief(self, *, max_agent: int = 200) -> dict[str, Any]:
        return {
            "agent": _norm(self.agent_text, width=max_agent),
            "commands": [
                {
                    "cmd": _norm(str(c.get("command") or ""), width=60),
                    "exit": c.get("exit_code"),
                }
                for c in self.commands[:8]
            ],
            "files": self.file_paths[:12],
            "mcp": self.mcp_tools[:8],
        }


@dataclass
class ObserverVerdict:
    action: str  # continue | suspect
    reason: str = ""
    evidence: list[str] = field(default_factory=list)


@dataclass
class ObserverLlmDecision:
    decision: str  # continue | interrupt
    message: str = ""
    tokens_input: int = 0
    tokens_output: int = 0
    tokens_cached: int = 0
    tokens_total: int = 0
    # True only when an HTTP LLM round-trip completed (usage may still be 0).
    invoked: bool = False
    error: str = ""


@dataclass
class PocObserverConfig:
    enabled: bool = True
    window_turns: int = 6
    max_interrupts: int = 2
    cooldown_turns: int = 2
    goal_summary: str = ""
    focus: str = "artifacts"
    closed_source: bool = False
    work_dir: Path | None = None
    report_path: Path | None = None
    nuclei_path: Path | None = None
    exp_path: Path | None = None


class TurnTracker:
    """Aggregate Codex JSONL items into turns ending at agent_message."""

    def __init__(self, window: int = 6) -> None:
        self.window = max(1, int(window))
        self._open = TurnSummary()
        self.turns: list[TurnSummary] = []
        self.turn_count = 0

    @property
    def window_turns(self) -> list[TurnSummary]:
        return self.turns[-self.window :]

    def feed(self, raw: dict[str, Any]) -> TurnSummary | None:
        if raw.get("type") != "item.completed":
            return None
        item = raw.get("item") or {}
        if not isinstance(item, dict):
            return None
        itype = item.get("type")

        if itype == "command_execution":
            self._open.commands.append(
                {
                    "command": item.get("command") or "",
                    "exit_code": item.get("exit_code"),
                    "output": (item.get("aggregated_output") or "")[:200],
                }
            )
            return None

        if itype == "file_change":
            changes = item.get("changes") or item.get("files") or []
            if isinstance(changes, list):
                for ch in changes:
                    if isinstance(ch, dict):
                        path = ch.get("path") or ch.get("file") or ""
                    else:
                        path = str(ch)
                    if path:
                        self._open.file_paths.append(str(path))
            path = item.get("path") or ""
            if path:
                self._open.file_paths.append(str(path))
            return None

        if itype in ("mcp_tool_call", "tool_call", "function_call"):
            name = (
                item.get("name")
                or item.get("tool")
                or item.get("server")
                or item.get("method")
                or ""
            )
            if name:
                self._open.mcp_tools.append(str(name))
            return None

        if itype == "agent_message":
            text = item.get("text") or ""
            self._open.agent_text = text
            sealed = self._open
            self._open = TurnSummary()
            self.turns.append(sealed)
            self.turn_count += 1
            if len(self.turns) > self.window * 3:
                self.turns = self.turns[-self.window * 2 :]
            return sealed

        return None

    def window_brief(self) -> list[dict[str, Any]]:
        return [t.brief() for t in self.window_turns]


class RuleEngine:
    """Heuristic drift detector — never kills; only continue/suspect."""

    def __init__(
        self,
        *,
        focus: str = "artifacts",
        closed_source: bool = False,
        min_turns: int = 3,
        repeat_fail: int = _FAIL_EXIT_THRESHOLD,
    ) -> None:
        self.focus = focus
        self.closed_source = closed_source
        self.min_turns = max(1, min_turns)
        self.repeat_fail = max(2, repeat_fail)

    def evaluate(self, turns: list[TurnSummary]) -> ObserverVerdict:
        if len(turns) < self.min_turns:
            return ObserverVerdict("continue", "window too short")

        evidence: list[str] = []
        cmds: list[dict[str, Any]] = []
        files: list[str] = []
        for t in turns:
            cmds.extend(t.commands)
            files.extend(t.file_paths)

        fail_fps: list[str] = []
        for c in cmds:
            code = c.get("exit_code")
            if code is None:
                continue
            try:
                ec = int(code)
            except (TypeError, ValueError):
                continue
            if ec != 0:
                fail_fps.append(_cmd_fingerprint(str(c.get("command") or "")))

        if fail_fps:
            top_fp, top_n = Counter(fail_fps).most_common(1)[0]
            if top_n >= self.repeat_fail and top_fp:
                evidence.append(f"same failing command x{top_n}: {top_fp}")

        target_writes = [p for p in files if _is_target_path(p)]
        non_target_writes = [p for p in files if p and not _is_target_path(p)]
        failed_n = len(fail_fps)

        if failed_n >= self.repeat_fail and not target_writes:
            evidence.append(
                f"{failed_n} failed commands in window with no target artifact writes"
            )

        if self.focus in ("reproduce", "nuclei") and non_target_writes and not target_writes:
            # writing report/enten while focus is reproduce/nuclei can still be ok if
            # those paths are target; here non-target only
            evidence.append(
                f"focus={self.focus} but only non-target file changes: "
                + ", ".join(non_target_writes[:4])
            )

        if self.focus == "reproduce":
            # lots of file edits to report/exp without any command that looks like running poc
            ran_poc = any(
                ".py" in str(c.get("command") or "").lower()
                or "python" in str(c.get("command") or "").lower()
                or "nuclei" in str(c.get("command") or "").lower()
                for c in cmds
            )
            only_docs = bool(files) and all(
                p.replace("\\", "/").endswith("report.md")
                or "/exp/" in p.replace("\\", "/")
                for p in files
            )
            if only_docs and not ran_poc and len(turns) >= self.min_turns:
                evidence.append(
                    "focus=reproduce but window only edits report/exp without running PoC"
                )

        if self.closed_source:
            dockerish = sum(
                1
                for c in cmds
                if any(h in str(c.get("command") or "").lower() for h in _DOCKER_CMD_HINTS)
            )
            if dockerish >= 3:
                evidence.append(
                    f"closed-source PoC spent {dockerish} commands on docker/compose"
                )

        if evidence:
            return ObserverVerdict(
                "suspect",
                reason=evidence[0],
                evidence=evidence,
            )
        return ObserverVerdict("continue", "no drift signals")


def _load_observer_prompt() -> str:
    path = Path(__file__).resolve().parents[1] / "prompts" / "poc_observer.md"
    if path.exists():
        return path.read_text(encoding="utf-8").rstrip()
    return (
        "You are an Observer. Given goal, progress, and recent turns, "
        'reply JSON only: {"decision":"continue"|"interrupt","message":"..."}.'
    )


def _parse_observer_decision(text: str) -> ObserverLlmDecision:
    found: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _add(obj: Any) -> None:
        if not isinstance(obj, dict):
            return
        key = json.dumps(obj, sort_keys=True, ensure_ascii=False)
        if key in seen:
            return
        seen.add(key)
        found.append(obj)

    s = (text or "").strip()
    if s:
        try:
            _add(json.loads(s))
        except json.JSONDecodeError:
            pass
        for chunk in re.findall(r"```(?:json)?\s*([\s\S]*?)```", s):
            piece = chunk.strip()
            if not piece:
                continue
            try:
                _add(json.loads(piece))
            except json.JSONDecodeError:
                pass
        if not found:
            decoder = json.JSONDecoder()
            idx = 0
            while True:
                start = s.find("{", idx)
                if start < 0:
                    break
                try:
                    obj, end = decoder.raw_decode(s, start)
                except json.JSONDecodeError:
                    idx = start + 1
                    continue
                _add(obj)
                idx = start + end

    for obj in found:
        decision = str(obj.get("decision") or "").strip().lower()
        if decision not in ("continue", "interrupt"):
            continue
        message = str(obj.get("message") or "").strip()
        if decision == "interrupt" and not message:
            message = (
                "## Observer correction\n"
                "Stop drifting. Return to the frozen PoC goals: complete report.md, "
                "generic Python PoC, nuclei templates, and result.json "
                "with reproduction_result=success and nuclei_result=hit. "
                "Do not expand scope; act on the current focus gap first."
            )
        return ObserverLlmDecision(decision=decision, message=message)
    return ObserverLlmDecision(decision="continue", message="")


def _usage_from_response(data: dict[str, Any]) -> tuple[int, int, int]:
    """Best-effort parse input/output/cached tokens from OpenAI-compatible payloads.

    cached 是 input 的子集（prompt cache hit），不是额外叠加。
    """
    usage = data.get("usage") if isinstance(data, dict) else None
    if not isinstance(usage, dict):
        return 0, 0, 0
    tin = usage.get("input_tokens")
    if tin is None:
        tin = usage.get("prompt_tokens")
    tout = usage.get("output_tokens")
    if tout is None:
        tout = usage.get("completion_tokens")
    cached = usage.get("cached_input_tokens")
    if cached is None:
        details = usage.get("input_tokens_details")
        if isinstance(details, dict) and details.get("cached_tokens") is not None:
            cached = details.get("cached_tokens")
    if cached is None:
        details = usage.get("prompt_tokens_details")
        if isinstance(details, dict) and details.get("cached_tokens") is not None:
            cached = details.get("cached_tokens")
    if cached is None:
        cached = usage.get("prompt_cache_hit_tokens")
    if cached is None:
        cached = usage.get("cache_read_input_tokens")
    if cached is None:
        cached = usage.get("cached_tokens")
    try:
        return int(tin or 0), int(tout or 0), int(cached or 0)
    except (TypeError, ValueError):
        return 0, 0, 0


def _chat_completions(
    url: str, headers: dict[str, str], payload: dict[str, Any]
) -> tuple[str, int, int, int]:
    with httpx.Client(timeout=45.0) as client:
        resp = client.post(url, headers=headers, json=payload)
        resp.raise_for_status()
        data = resp.json()
    tin, tout, tcached = _usage_from_response(data if isinstance(data, dict) else {})
    # chat completions
    choices = data.get("choices") or []
    if choices:
        msg = choices[0].get("message") or {}
        content = msg.get("content")
        if isinstance(content, str):
            return content, tin, tout, tcached
        if isinstance(content, list):
            parts = []
            for p in content:
                if isinstance(p, dict) and p.get("type") == "text":
                    parts.append(str(p.get("text") or ""))
                elif isinstance(p, str):
                    parts.append(p)
            return "\n".join(parts), tin, tout, tcached
    # responses API shape
    if isinstance(data.get("output_text"), str):
        return data["output_text"], tin, tout, tcached
    output = data.get("output") or []
    texts: list[str] = []
    for item in output:
        if not isinstance(item, dict):
            continue
        for part in item.get("content") or []:
            if isinstance(part, dict) and part.get("type") in ("output_text", "text"):
                texts.append(str(part.get("text") or ""))
    return "\n".join(texts), tin, tout, tcached


def call_observer_llm(
    *,
    goal_summary: str,
    focus: str,
    progress: dict[str, Any] | None,
    window_brief: list[dict[str, Any]],
    rule_reason: str,
    rule_evidence: list[str],
) -> ObserverLlmDecision:
    """Independent one-shot LLM call. Never resumes the PoC Codex session."""
    from .codex_llm_config import chat_completions_url, responses_url
    from .llm_settings import resolve_role_llm_from_db, resolved_to_endpoint

    prompt_body = _load_observer_prompt()
    payload_ctx = {
        "goal": goal_summary,
        "focus": focus,
        "progress": progress or {},
        "recent_turns": window_brief,
        "rule_reason": rule_reason,
        "rule_evidence": rule_evidence,
    }
    user = (
        f"{prompt_body}\n\n## Review input\n```json\n"
        + json.dumps(payload_ctx, ensure_ascii=False, indent=2)
        + "\n```\n"
    )

    resolved = resolve_role_llm_from_db("observer")
    if resolved is None or (not resolved.base_url and not resolved.api_key):
        return ObserverLlmDecision(
            decision="continue",
            message="",
            error="无 API 端点/密钥（设置中的 Observer 模型 / AUTOPOC_CODEX_* / ~/.codex 均未配置）",
        )
    endpoint = resolved_to_endpoint(resolved)

    base = endpoint.base_url
    model = endpoint.model
    wire = endpoint.wire_api
    api_key = endpoint.api_key

    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    try:
        if wire == "chat":
            url = chat_completions_url(base)
            text, tin, tout, tcached = _chat_completions(
                url,
                headers,
                {
                    "model": model,
                    "temperature": 0,
                    "messages": [
                        {
                            "role": "system",
                            "content": "Return one JSON object only. No markdown fences.",
                        },
                        {"role": "user", "content": user},
                    ],
                },
            )
        else:
            # OpenAI-compatible responses API (respect wire_api; /v1 ≠ chat)
            url = responses_url(base)
            text, tin, tout, tcached = _chat_completions(
                url,
                headers,
                {
                    "model": model,
                    "input": [
                        {
                            "role": "system",
                            "content": [
                                {
                                    "type": "input_text",
                                    "text": "Return one JSON object only. No markdown fences.",
                                }
                            ],
                        },
                        {
                            "role": "user",
                            "content": [{"type": "input_text", "text": user}],
                        },
                    ],
                },
            )
    except Exception as exc:  # noqa: BLE001
        return ObserverLlmDecision(
            decision="continue",
            message="",
            error=f"{type(exc).__name__}: {exc}",
        )

    if not (text or "").strip():
        return ObserverLlmDecision(
            decision="continue",
            message="",
            tokens_input=tin,
            tokens_output=tout,
            tokens_cached=tcached,
            tokens_total=tin + tout,
            invoked=True,
        )
    decision = _parse_observer_decision(text)
    decision.tokens_input = tin
    decision.tokens_output = tout
    decision.tokens_cached = tcached
    decision.tokens_total = tin + tout
    decision.invoked = True
    return decision


def _snapshot_progress(cfg: PocObserverConfig) -> dict[str, Any]:
    if not cfg.work_dir:
        return {"focus": cfg.focus}
    try:
        from .pipeline.util import assess_poc_progress

        report = cfg.report_path or (cfg.work_dir.parent / "report.md")
        nuclei = cfg.nuclei_path or (cfg.work_dir.parent / "nuclei")
        exp = cfg.exp_path or (cfg.work_dir.parent / "exp")
        return assess_poc_progress(cfg.work_dir, report, nuclei, exp)
    except Exception:  # noqa: BLE001
        return {"focus": cfg.focus}


class PocObserverRuntime:
    """Non-destructive suspect → async LLM; interrupt sets abort on stream state."""

    def __init__(
        self,
        config: PocObserverConfig,
        state: Any,
        on_event: Callable[[dict[str, Any]], None] | None = None,
        *,
        interrupts_remaining: int = 2,
    ) -> None:
        self.config = config
        self.state = state
        self.on_event = on_event
        self.interrupts_remaining = max(0, int(interrupts_remaining))
        self.tracker = TurnTracker(window=config.window_turns)
        self.rules = RuleEngine(
            focus=config.focus,
            closed_source=config.closed_source,
            min_turns=min(3, config.window_turns),
        )
        self._lock = threading.Lock()
        self._review_inflight = False
        self._cooldown_until_turn = 0
        self.tokens_input = 0
        self.tokens_output = 0
        self.tokens_cached = 0
        self.tokens_total = 0

    def _add_tokens(self, decision: ObserverLlmDecision) -> None:
        tin = int(getattr(decision, "tokens_input", 0) or 0)
        tout = int(getattr(decision, "tokens_output", 0) or 0)
        tcached = int(getattr(decision, "tokens_cached", 0) or 0)
        with self._lock:
            self.tokens_input += tin
            self.tokens_output += tout
            self.tokens_cached += tcached
            self.tokens_total += tin + tout

    def _emit(self, text: str, *, kind: str = "system") -> None:
        if self.on_event:
            try:
                self.on_event({"kind": kind, "text": text})
            except Exception:  # noqa: BLE001
                pass

    def _emit_usage(self, decision: ObserverLlmDecision, *, summary: str) -> None:
        """Log Observer LLM usage with input/output split (and a structured tokens event)."""
        tin = int(decision.tokens_input or 0)
        tout = int(decision.tokens_output or 0)
        tcached = int(decision.tokens_cached or 0)
        total = int(decision.tokens_total or 0) or (tin + tout)
        usage = ""
        if tin or tout or total:
            usage = f"；tokens in={tin} out={tout}"
            if tcached:
                usage += f" cached={tcached}"
            usage += f" total={total}"
        self._emit(f"{summary}{usage}")
        if self.on_event and (tin or tout or total):
            try:
                self.on_event(
                    {
                        "kind": "tokens",
                        "source": "observer",
                        "input": tin,
                        "output": tout,
                        "cached": tcached,
                        "total": total,
                    }
                )
            except Exception:  # noqa: BLE001
                pass

    def observe(self, raw: dict[str, Any]) -> None:
        if not self.config.enabled or self.interrupts_remaining <= 0:
            return
        if getattr(self.state, "abort_event", None) is not None and self.state.abort_event.is_set():
            return

        # File-level: forbidden compose restart — fix + interrupt (no LLM)
        if self._maybe_interrupt_compose_restart(raw):
            return

        sealed = self.tracker.feed(raw)
        if sealed is None:
            return

        with self._lock:
            if self._review_inflight:
                return
            if self.tracker.turn_count <= self._cooldown_until_turn:
                return

        verdict = self.rules.evaluate(self.tracker.window_turns)
        if verdict.action != "suspect":
            return

        with self._lock:
            if self._review_inflight:
                return
            if self.tracker.turn_count <= self._cooldown_until_turn:
                return
            self._review_inflight = True

        self._emit(f"Observer 可疑：{verdict.reason}")
        threading.Thread(
            target=self._review,
            args=(verdict, list(self.tracker.window_brief())),
            daemon=True,
        ).start()

    def _maybe_interrupt_compose_restart(self, raw: dict[str, Any]) -> bool:
        """Deterministic compose restart guard during PoC (may recreate labs)."""
        work = self.config.work_dir
        if work is None:
            return False
        if raw.get("type") != "item.completed":
            return False
        item = raw.get("item") or {}
        if not isinstance(item, dict):
            return False
        if item.get("type") not in ("file_change", "command_execution", "agent_message"):
            return False

        from .compose_restart import (
            find_restart_violations,
            fix_compose_restart_policies,
            format_observer_correction,
        )

        violations = find_restart_violations(work)
        if not violations:
            return False

        with self._lock:
            # cooldown_until_turn==0 means never interrupted via this path yet
            if self._cooldown_until_turn and self.tracker.turn_count <= self._cooldown_until_turn:
                return False

        fixed = fix_compose_restart_policies(work)
        if getattr(self.state, "abort_event", None) is not None and self.state.abort_event.is_set():
            return False
        if getattr(self.state, "proc_exited", False):
            return False

        paths = ", ".join(sorted({str(v.path.name) for v in violations}))
        self._emit(
            f"Observer 文件纠偏：禁止的 compose restart（{paths}）"
            + (f"；已改写 {len(fixed)} 个文件" if fixed else ""),
        )
        msg = format_observer_correction(
            work_dir=work, violations=violations, fixed=fixed
        )
        self.state.observer_aborted = True
        self.state.observer_reason = "compose restart policy forbidden"
        self.state.observer_message = msg
        with self._lock:
            self._cooldown_until_turn = (
                self.tracker.turn_count + max(0, self.config.cooldown_turns)
            )
            self.interrupts_remaining = max(0, self.interrupts_remaining - 1)
        self.state.abort_event.set()
        return True

    def _review(self, verdict: ObserverVerdict, window_brief: list[dict[str, Any]]) -> None:
        decision = ObserverLlmDecision(decision="continue", message="")
        try:
            progress = _snapshot_progress(self.config)
            decision = call_observer_llm(
                goal_summary=self.config.goal_summary,
                focus=str(progress.get("focus") or self.config.focus),
                progress=progress,
                window_brief=window_brief,
                rule_reason=verdict.reason,
                rule_evidence=list(verdict.evidence),
            )
            self._add_tokens(decision)
        except Exception as exc:  # noqa: BLE001
            self._emit(f"Observer 审查失败（不打断）：{exc}", kind="system")
            decision = ObserverLlmDecision(
                decision="continue", message="", error=str(exc)
            )
        finally:
            with self._lock:
                self._review_inflight = False

        if not decision.invoked:
            reason = (decision.error or "LLM 未调用").strip()
            with self._lock:
                self._cooldown_until_turn = (
                    self.tracker.turn_count + max(0, self.config.cooldown_turns)
                )
            self._emit(f"Observer LLM 未调用（{reason}），默认不打断")
            return

        if decision.decision != "interrupt":
            with self._lock:
                self._cooldown_until_turn = (
                    self.tracker.turn_count + max(0, self.config.cooldown_turns)
                )
            self._emit_usage(
                decision, summary="Observer 确认 continue（不打断原进程）"
            )
            return

        # Late interrupt after process already exiting: discard
        if getattr(self.state, "abort_event", None) is not None and self.state.abort_event.is_set():
            return
        if getattr(self.state, "proc_exited", False):
            return

        msg = (decision.message or "").strip()
        if not msg:
            msg = (
                "## Observer correction\n"
                "Return to the frozen PoC deliverables and current focus. "
                "Stop ineffective retries; produce/verify artifacts toward "
                "reproduction_result=success and nuclei_result=hit."
            )
        self.state.observer_aborted = True
        self.state.observer_reason = verdict.reason
        self.state.observer_message = msg
        self._emit_usage(
            decision, summary=f"Observer 确认 interrupt：{verdict.reason}"
        )
        self.state.abort_event.set()
