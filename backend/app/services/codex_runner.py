from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

from ..config import settings
from .commentary_watchdog import CommentaryLoopWatchdog
from .docker_observer import DockerObserverConfig, DockerObserverRuntime
from .live_log import live_log, simplify_codex_event
from .llm_settings import ResolvedLlm
from .poc_observer import PocObserverConfig, PocObserverRuntime

SESSION_RE = re.compile(r"session id:\s*([0-9a-fA-F-]{8,})", re.IGNORECASE)
_STDERR_DIAG_LIMIT = 500
# API 限流：不判失败，休眠后继续（docker / poc 等经 CodexRunner 的阶段）
_RATE_LIMIT_SLEEP_SEC = 90
_RATE_LIMIT_MAX_RETRIES = 20
_RATE_LIMIT_RESUME_PROMPT = (
    "刚才因 API 429 Too Many Requests 限流中断。"
    "请从中断处继续完成任务，不要无故重来。"
)
_CONTINUE_AFTER_USER_PROMPT = (
    "用户消息已处理完毕。请继续完成此前未完成的任务目标，"
    "不要因为刚才的用户对话而停止；若用户要求调整方向，在满足其要求的前提下继续推进 Goals。"
)

ObserverConfig = PocObserverConfig | DockerObserverConfig
ObserverRuntime = PocObserverRuntime | DockerObserverRuntime


@dataclass
class CodexResult:
    returncode: int
    stdout: str
    stderr: str
    session_id: str | None
    timed_out: bool = False
    last_message: str = ""
    last_message_path: Path | None = None
    stderr_snapshot: str = ""
    agent_text: str = ""
    loop_aborted: bool = False
    loop_reason: str = ""
    cancelled: bool = False
    observer_aborted: bool = False
    observer_reason: str = ""
    observer_message: str = ""
    user_aborted: bool = False
    user_message: str = ""
    tokens_input: int = 0
    tokens_output: int = 0
    tokens_cached: int = 0  # ⊆ tokens_input（Codex cached_input_tokens）
    tokens_total: int = 0
    # Observer：仅独立 LLM 审查用量（打断后 resume 计入上方 Worker token）
    tokens_observer_input: int = 0
    tokens_observer_output: int = 0
    tokens_observer_cached: int = 0
    tokens_observer_total: int = 0

    @property
    def parse_text(self) -> str:
        """优先用 -o 落盘正文 / 聚合 agent_message，再退回 stdout（兼容非 --json）。"""
        for candidate in (self.last_message, self.agent_text, self.stdout):
            if candidate and candidate.strip():
                return candidate
        return ""

    @property
    def failed(self) -> bool:
        return (
            self.timed_out
            or self.loop_aborted
            or self.cancelled
            or self.observer_aborted
            or self.user_aborted
            or self.returncode not in (0, None)
        )

    def stderr_tail(self, n: int = 8) -> str:
        text = (self.stderr_snapshot or self.stderr or "").strip()
        if not text:
            return ""
        lines = text.splitlines()
        return "\n".join(lines[-n:])


def _looks_like_rate_limit(text: str) -> bool:
    """识别 OpenAI / 兼容网关的 429 限流文案。"""
    t = (text or "").lower()
    if not t:
        return False
    if "too many request" in t:  # Request / Requests
        return True
    if "rate_limit" in t or "ratelimit" in t:
        return True
    if "rate limit" in t and ("exceed" in t or "429" in t or "error" in t):
        return True
    if "429" in t and ("too many" in t or "rate" in t):
        return True
    # 阿里云 MaaS 等：ServiceUnavailable + capacity / throttle
    if "throttl" in t:
        return True
    if "system capacity" in t:
        return True
    if "serviceunavailable" in t or "service unavailable" in t:
        return True
    return False


def _is_codex_rate_limited(result: CodexResult) -> bool:
    """仅在进程失败时根据 stderr/stdout 判定限流，避免正文误伤。"""
    if (
        result.cancelled
        or result.timed_out
        or result.loop_aborted
        or result.observer_aborted
        or result.user_aborted
    ):
        return False
    if result.returncode in (0, None):
        return False
    blob = "\n".join(
        x
        for x in (
            result.stderr,
            result.stderr_snapshot,
            result.stdout,
            result.last_message,
        )
        if x
    )
    return _looks_like_rate_limit(blob)


def _interruptible_sleep(
    seconds: float,
    cancel_event: threading.Event | None,
) -> float:
    """休眠最多 seconds 秒；若取消则提前返回。返回实际休眠秒数。"""
    if seconds <= 0:
        return 0.0
    started = time.time()
    end = started + seconds
    while True:
        if cancel_event is not None and cancel_event.is_set():
            return max(0.0, time.time() - started)
        remaining = end - time.time()
        if remaining <= 0:
            return max(0.0, time.time() - started)
        wait = min(1.0, remaining)
        if cancel_event is not None:
            cancel_event.wait(timeout=wait)
        else:
            time.sleep(wait)


def _codex_home() -> Path:
    raw = (os.environ.get("CODEX_HOME") or "").strip()
    return Path(raw).expanduser() if raw else Path.home() / ".codex"


def _find_codex_rollout(session_id: str) -> Path | None:
    """定位 ~/.codex/sessions/**/rollout-*-{session_id}.jsonl。"""
    sid = (session_id or "").strip()
    if not sid:
        return None
    home = _codex_home()
    needle = f"rollout-*-{sid}.jsonl"
    for root_name in ("sessions", "archived_sessions"):
        root = home / root_name
        if not root.is_dir():
            continue
        try:
            matches = sorted(root.rglob(needle))
        except OSError:
            continue
        if matches:
            return matches[-1]
    return None


def _read_rollout_total_usage(session_id: str) -> tuple[int, int, int] | None:
    """从 session rollout 读取最新 total_token_usage（input, output, cached）。

    Codex 在 turn 进行中就会写 event_msg/token_count；timeout 杀进程时
    --json 流往往没有 turn.completed，但 rollout 里通常已有用量。
    """
    path = _find_codex_rollout(session_id)
    if path is None or not path.is_file():
        return None
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if not data:
        return None
    # 大文件从尾部倒着扫最近的 token_count
    chunk = data[-min(len(data), 512_000) :]
    text = chunk.decode("utf-8", errors="replace")
    for line in reversed(text.splitlines()):
        line_s = line.strip()
        if not line_s or "token_count" not in line_s or "total_token_usage" not in line_s:
            continue
        try:
            obj = json.loads(line_s)
        except json.JSONDecodeError:
            continue
        payload = obj.get("payload") if isinstance(obj, dict) else None
        if not isinstance(payload, dict) or payload.get("type") != "token_count":
            continue
        info = payload.get("info") if isinstance(payload.get("info"), dict) else {}
        total = info.get("total_token_usage") if isinstance(info, dict) else None
        if not isinstance(total, dict):
            continue
        try:
            tin = int(total.get("input_tokens") or 0)
            tout = int(total.get("output_tokens") or 0)
            cached = int(total.get("cached_input_tokens") or 0)
        except (TypeError, ValueError):
            continue
        if tin or tout:
            return tin, tout, cached
    return None


def _usage_delta(
    final: tuple[int, int, int] | None,
    baseline: tuple[int, int, int] | None,
) -> tuple[int, int, int] | None:
    if final is None:
        return None
    b_in, b_out, b_cached = baseline or (0, 0, 0)
    tin = max(0, final[0] - b_in)
    tout = max(0, final[1] - b_out)
    cached = max(0, final[2] - b_cached)
    if not (tin or tout):
        return None
    return tin, tout, cached


@dataclass
class _StreamState:
    stdout_chunks: list[str] = field(default_factory=list)
    stderr_chunks: list[str] = field(default_factory=list)
    found_session: list[str] = field(default_factory=list)
    agent_parts: list[str] = field(default_factory=list)
    seen_seq: set[str] = field(default_factory=set)
    stderr_snapshot: str = ""
    loop_reason: str = ""
    abort_event: threading.Event = field(default_factory=threading.Event)
    observer_aborted: bool = False
    observer_reason: str = ""
    observer_message: str = ""
    user_aborted: bool = False
    user_message: str = ""
    proc_exited: bool = False
    tokens_input: int = 0
    tokens_output: int = 0
    tokens_cached: int = 0


@dataclass
class _ActiveRun:
    """按 vuln_id 登记的进行中 Codex 轮次，供人工注入打断/排队。"""

    vuln_id: int
    stream_label: str
    cancel_event: threading.Event | None = None
    session_id: str | None = None
    state: _StreamState | None = None
    pending_message: str | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)

def extract_session(
    stderr: str,
    stdout: str = "",
    *,
    preset: str | None = None,
) -> str | None:
    """提取 session id。调用方已预置则直接信任，不从输出抢。"""
    if preset:
        return preset
    for text in (stderr, stdout):
        m = SESSION_RE.search(text or "")
        if m:
            return m.group(1)
    return None


def extract_json_objects(text: str) -> list[dict[str, Any]]:
    """三层兜底：整体 loads → fenced 块 → raw_decode，segment 去重。"""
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
    if not s:
        return found

    # 1) 整体 strip 后直接 loads
    try:
        _add(json.loads(s))
        if found:
            return found
    except json.JSONDecodeError:
        pass

    # 2) 提取 ```json / ``` fenced 块
    for chunk in re.findall(r"```(?:json)?\s*([\s\S]*?)```", s):
        piece = chunk.strip()
        if not piece:
            continue
        try:
            _add(json.loads(piece))
        except json.JSONDecodeError:
            pass

    # 3) 按 `{` 位置逐个 raw_decode
    decoder = json.JSONDecoder()
    for chunk in [s, *re.findall(r"```(?:json)?\s*([\s\S]*?)```", s)]:
        body = chunk.strip()
        if not body:
            continue
        idx = 0
        while True:
            start = body.find("{", idx)
            if start < 0:
                break
            try:
                obj, end = decoder.raw_decode(body, start)
            except json.JSONDecodeError:
                idx = start + 1
                continue
            _add(obj)
            idx = start + end

    return found


def extract_agent_text_from_jsonl(stdout: str) -> str:
    """从 --json JSONL 里拼接 agent_message 正文，供解析兜底。"""
    parts: list[str] = []
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            raw = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(raw, dict) or raw.get("type") != "item.completed":
            continue
        item = raw.get("item") or {}
        if item.get("type") != "agent_message":
            continue
        text = item.get("text") or ""
        if text.strip():
            parts.append(text)
    return "\n".join(parts)


def load_prompt(name: str, *, with_hygiene: bool = True) -> str:
    base = Path(__file__).resolve().parents[1] / "prompts"
    text = (base / name).read_text(encoding="utf-8").rstrip()
    if with_hygiene:
        hygiene = base / "hygiene.md"
        if hygiene.exists():
            text = f"{text}\n\n{hygiene.read_text(encoding='utf-8').rstrip()}\n"
    return text


def _provider_config_overrides(llm: ResolvedLlm | None = None) -> list[str]:
    """内联 -c provider 配置；exec / resume 必须逐字一致。"""
    from .llm_settings import ResolvedLlm as _RL
    from .llm_settings import prepare_llm_for_codex

    if llm is not None:
        llm = prepare_llm_for_codex(llm)
    elif (settings.codex_wire_api or "").strip().lower() == "chat" and (
        settings.codex_base_url or ""
    ).strip():
        # env 回退路径：AUTOPOC_CODEX_WIRE_API=chat 时同样经透明代理
        llm = prepare_llm_for_codex(
            _RL(
                base_url=(settings.codex_base_url or "").strip(),
                wire_api="chat",
                model=(settings.codex_model or "").strip(),
                env_key=(settings.codex_env_key or "OPENAI_API_KEY").strip()
                or "OPENAI_API_KEY",
                api_key=(
                    os.environ.get(settings.codex_env_key or "OPENAI_API_KEY") or ""
                ).strip()
                or (os.environ.get("OPENAI_API_KEY") or "").strip(),
                reasoning_effort=(settings.codex_reasoning_effort or "").strip(),
                source="AUTOPOC_CODEX_*+wire_gateway",
            )
        )

    if llm is not None:
        base = (llm.base_url or "").strip()
        wire = (llm.wire_api or "responses").strip() or "responses"
        env_key = (llm.env_key or "OPENAI_API_KEY").strip() or "OPENAI_API_KEY"
        effort = (llm.reasoning_effort or "").strip()
    else:
        base = (settings.codex_base_url or "").strip()
        wire = settings.codex_wire_api or "responses"
        env_key = settings.codex_env_key or "OPENAI_API_KEY"
        effort = (settings.codex_reasoning_effort or "").strip()

    if wire == "chat":
        # Codex 已移除 chat；若未成功改写，强制 responses 以免 CLI 硬错误
        wire = "responses"

    if not base:
        overrides: list[str] = []
    else:
        overrides = [
            'model_provider="custom"',
            'model_providers.custom.name="custom"',
            f'model_providers.custom.wire_api="{wire}"',
            f'model_providers.custom.base_url="{base}"',
            f'model_providers.custom.env_key="{env_key}"',
        ]
    if effort:
        overrides.append(f'model_reasoning_effort="{effort}"')
    return overrides


def _build_cmd(
    prompt: str,
    cwd: Path,
    session_id: str | None,
    *,
    output_file: Path | None = None,
    llm: ResolvedLlm | None = None,
    mcp_allowlist: Sequence[str] | None = None,
) -> list[str]:
    """构造 codex CLI 命令（对齐 codex-cli skill）。

    - 普通 exec：``codex exec [opts] --cd <dir> -- <prompt>``
    - resume：``codex exec resume <session> [opts] -- <prompt>``
      - resume **不支持** ``--cd``，工作目录由 Popen cwd 保证
      - prompt 必须用 ``--`` 分隔，避免 prompt 内 ``--xxx`` 被当选项
      - 两阶段 ``-c`` 配置块逐字一致（含 MCP 白名单）
    """
    from .codex_mcp import mcp_config_overrides
    from .llm_settings import prepare_llm_for_codex

    llm = prepare_llm_for_codex(llm)

    if session_id:
        cmd = [settings.codex_bin, "exec", "resume", session_id]
    else:
        cmd = [settings.codex_bin, "exec"]

    cmd.append("--json")
    if settings.bypass_codex_sandbox:
        cmd.append("--dangerously-bypass-approvals-and-sandbox")
    if settings.skip_git_repo_check:
        cmd.append("--skip-git-repo-check")

    model = ""
    if llm is not None:
        model = (llm.model or "").strip()
    elif settings.codex_model:
        model = settings.codex_model.strip()
    if model:
        cmd += ["--model", model]

    for override in _provider_config_overrides(llm):
        cmd += ["-c", override]
    for override in mcp_config_overrides(mcp_allowlist):
        cmd += ["-c", override]

    if output_file is not None:
        cmd += ["--output-last-message", str(output_file)]

    if not session_id:
        cmd += ["--cd", str(cwd)]
    cmd += ["--", prompt]
    return cmd


def _pump_stderr(
    stream,
    state: _StreamState,
    on_session: Callable[[str], None] | None,
) -> None:
    try:
        for chunk in iter(lambda: stream.read(4096), ""):
            if not chunk:
                break
            state.stderr_chunks.append(chunk)
            # 快照随写随存，超时杀进程后宽 except 也不会丢 session 诊断
            state.stderr_snapshot = "".join(state.stderr_chunks)
            if on_session:
                m = SESSION_RE.search(chunk)
                if m:
                    on_session(m.group(1))
    finally:
        stream.close()


def _pump_jsonl(
    stream,
    state: _StreamState,
    on_event: Callable[[dict[str, Any]], None] | None,
    on_session: Callable[[str], None] | None,
    watchdog: CommentaryLoopWatchdog | None = None,
    observer: ObserverRuntime | None = None,
) -> None:
    try:
        for line in iter(stream.readline, ""):
            if state.abort_event.is_set():
                break
            state.stdout_chunks.append(line)
            line_s = line.strip()
            if not line_s:
                continue
            try:
                raw = json.loads(line_s)
            except json.JSONDecodeError:
                continue
            if not isinstance(raw, dict):
                continue
            if raw.get("type") == "thread.started" and on_session:
                tid = raw.get("thread_id")
                if tid:
                    on_session(str(tid))
            if raw.get("type") == "item.completed":
                item = raw.get("item") or {}
                if item.get("type") == "agent_message":
                    text = item.get("text") or ""
                    if text.strip():
                        state.agent_parts.append(text)
            if watchdog is not None:
                reason = watchdog.observe(raw)
                if reason:
                    state.loop_reason = reason
                    state.abort_event.set()
                    if on_event:
                        on_event(
                            {
                                "kind": "error",
                                "text": f"aborted commentary loop: {reason}",
                            }
                        )
                    break
            if observer is not None:
                try:
                    observer.observe(raw)
                except Exception:  # noqa: BLE001
                    pass
                if state.abort_event.is_set() and (
                    state.observer_aborted or state.user_aborted
                ):
                    break
            ev = simplify_codex_event(raw)
            if not ev:
                continue
            if ev.get("kind") == "tokens":
                state.tokens_input += int(ev.get("input") or 0)
                state.tokens_output += int(ev.get("output") or 0)
                state.tokens_cached += int(ev.get("cached") or 0)
            if not on_event:
                continue
            dedupe_key = f"{ev.get('kind')}:{ev.get('seq', '')}:{ev.get('phase', '')}"
            if ev.get("seq") and dedupe_key in state.seen_seq:
                continue
            if ev.get("seq"):
                state.seen_seq.add(dedupe_key)
            on_event(ev)
    finally:
        stream.close()


def _kill_process_tree(proc: subprocess.Popen[str]) -> None:
    """杀进程组，避免只 kill 主进程留下工具子进程（陷阱 #9）。"""
    if proc.poll() is not None:
        return
    pid = proc.pid
    try:
        os.killpg(pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate()
        except Exception:  # noqa: BLE001
            pass
    try:
        proc.wait(timeout=3)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except Exception:  # noqa: BLE001
            pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


class CodexRunner:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active_procs: list[subprocess.Popen[str]] = []
        self._active_by_vuln: dict[int, _ActiveRun] = {}

    def cancel_active(self) -> int:
        """立即杀掉当前活跃的 Codex 进程（用于自动模式停止）。"""
        with self._lock:
            procs = list(self._active_procs)
        for proc in procs:
            _kill_process_tree(proc)
        return len(procs)

    def has_active_vuln(self, vuln_id: int) -> bool:
        with self._lock:
            return vuln_id in self._active_by_vuln

    def inject_user_message(self, vuln_id: int, text: str) -> bool:
        """向进行中的 Codex 注入用户消息：打断当前进程并 resume，或排队到下一轮。

        仅注入用户原文，不附加任何包装上下文。
        返回 False 表示该 vuln 当前没有活跃 Codex（应走空闲接续路径）。
        """
        prompt = (text or "").strip()
        if not prompt:
            return False
        with self._lock:
            handle = self._active_by_vuln.get(vuln_id)
        if handle is None:
            return False
        if handle.cancel_event is not None and handle.cancel_event.is_set():
            return False
        with handle.lock:
            state = handle.state
            if (
                state is not None
                and not state.proc_exited
                and not state.abort_event.is_set()
            ):
                has_session = bool(handle.session_id or state.found_session)
                if has_session:
                    state.user_aborted = True
                    state.user_message = prompt
                    state.abort_event.set()
                else:
                    # 首轮尚未拿到 session：排队，等本轮结束后再 resume 注入
                    handle.pending_message = prompt
                return True
            # 进程已在收尾 / Observer 已打断：排队，由 run() 下一轮消费
            handle.pending_message = prompt
            return True

    def run(
        self,
        prompt: str,
        *,
        cwd: Path,
        timeout: int,
        log_path: Path | None = None,
        session_id: str | None = None,
        job_id: int | None = None,
        vuln_id: int | None = None,
        stream_label: str = "codex",
        on_session: Callable[[str], None] | None = None,
        conclude_prompt: str | None = None,
        conclude_timeout: int | None = None,
        needs_conclude: Callable[[CodexResult], bool] | None = None,
        cancel_event: threading.Event | None = None,
        observer: ObserverConfig | None = None,
        llm: ResolvedLlm | None = None,
        chat_only: bool = False,
        mcp_allowlist: Sequence[str] | None = None,
    ) -> CodexResult:
        """跑一轮 Codex。

        chat_only=True：底部输入框空闲接续对话，整段 run 仅为用户消息，
        结束后不自动续跑阶段 Goals（调用方也不应据此改漏洞状态）。
        mcp_allowlist：本次注入的 MCP 名；None 视为空（禁用用户配置中的其它 MCP）。
        exec / resume / conclude 必须使用同一白名单，``-c`` 才能逐字一致。
        """
        on_event: Callable[[dict[str, Any]], None] | None = None
        if vuln_id is not None and job_id is not None:

            def on_event(ev: dict[str, Any]) -> None:
                level = "ERROR" if ev.get("kind") == "error" else "DEBUG"
                live_log.append_vuln_event(
                    job_id, vuln_id, {**ev, "phase_label": stream_label}, level=level
                )

        elif job_id is not None:

            def on_event(ev: dict[str, Any]) -> None:
                level = "ERROR" if ev.get("kind") == "error" else "DEBUG"
                live_log.append_event(job_id, {**ev, "phase_label": stream_label}, level=level)

        handle: _ActiveRun | None = None
        if vuln_id is not None:
            handle = _ActiveRun(
                vuln_id=vuln_id,
                stream_label=stream_label,
                cancel_event=cancel_event,
                session_id=session_id,
            )
            with self._lock:
                self._active_by_vuln[vuln_id] = handle

        overall_deadline = time.time() + max(1, int(timeout))
        current_prompt = prompt
        current_session = session_id
        intervenes = 0
        user_injects = 0
        # 阶段进行中注入用户消息后，需在答完后自动续跑原任务，避免阶段提前结束改状态
        resume_goals_after_user = False
        rate_limit_retries = 0
        max_interrupts = (
            max(0, int(observer.max_interrupts))
            if observer is not None and observer.enabled
            else 0
        )
        merged_stdout: list[str] = []
        merged_stderr: list[str] = []
        acc_tokens_in = 0
        acc_tokens_out = 0
        acc_tokens_cached = 0
        acc_obs_in = 0
        acc_obs_out = 0
        acc_obs_cached = 0
        result = CodexResult(returncode=1, stdout="", stderr="", session_id=session_id)

        def _accumulate_tokens(r: CodexResult) -> None:
            nonlocal acc_tokens_in, acc_tokens_out, acc_tokens_cached
            nonlocal acc_obs_in, acc_obs_out, acc_obs_cached
            # Worker Codex（含 Observer 打断后的 resume）一律计入本阶段 token
            tin = int(r.tokens_input or 0)
            tout = int(r.tokens_output or 0)
            tcached = int(r.tokens_cached or 0)
            acc_tokens_in += tin
            acc_tokens_out += tout
            acc_tokens_cached += tcached
            # Observer 仅计独立 LLM 审查，不把 resume 再记一遍
            acc_obs_in += int(r.tokens_observer_input or 0)
            acc_obs_out += int(r.tokens_observer_output or 0)
            acc_obs_cached += int(r.tokens_observer_cached or 0)

        def _stamp_tokens(r: CodexResult) -> CodexResult:
            r.tokens_input = acc_tokens_in
            r.tokens_output = acc_tokens_out
            r.tokens_cached = acc_tokens_cached
            r.tokens_total = acc_tokens_in + acc_tokens_out
            r.tokens_observer_input = acc_obs_in
            r.tokens_observer_output = acc_obs_out
            r.tokens_observer_cached = acc_obs_cached
            r.tokens_observer_total = acc_obs_in + acc_obs_out
            return r

        try:
            while True:
                remaining = max(60, int(overall_deadline - time.time()))
                if time.time() >= overall_deadline:
                    result.timed_out = True
                    result.returncode = 124
                    break

                suffix_n = intervenes + user_injects
                result = self._execute(
                    current_prompt,
                    cwd=cwd,
                    timeout=remaining,
                    log_path=log_path
                    if suffix_n == 0
                    else (
                        log_path.with_suffix(f".inject{suffix_n}.log")
                        if log_path
                        else None
                    ),
                    session_id=current_session,
                    on_event=on_event,
                    on_session=on_session,
                    stream_label=stream_label
                    if suffix_n == 0
                    else f"{stream_label}:inject{suffix_n}",
                    cancel_event=cancel_event,
                    observer=observer if (observer and observer.enabled) else None,
                    observer_interrupts_remaining=max_interrupts - intervenes,
                    llm=llm,
                    active=handle,
                    mcp_allowlist=mcp_allowlist,
                )
                _accumulate_tokens(result)
                if result.stdout:
                    merged_stdout.append(result.stdout)
                if result.stderr:
                    merged_stderr.append(result.stderr)
                if result.session_id and handle is not None:
                    with handle.lock:
                        handle.session_id = result.session_id

                if result.cancelled or (cancel_event is not None and cancel_event.is_set()):
                    result.cancelled = True
                    result.stdout = "\n".join(merged_stdout)
                    result.stderr = "\n".join(merged_stderr)
                    return _stamp_tokens(result)

                # 本轮由用户直接打断 → 优先 resume 用户消息（不计入 Observer 上限）
                if (
                    result.user_aborted
                    and result.session_id
                    and (result.user_message or "").strip()
                ):
                    # 若同时排了队，合并进本轮（本轮已是用户打断）
                    user_msg = (result.user_message or "").strip()
                    if handle is not None:
                        with handle.lock:
                            pending = (handle.pending_message or "").strip()
                            if pending:
                                user_msg = pending
                                handle.pending_message = None
                    if on_event:
                        on_event(
                            {
                                "kind": "system",
                                "text": "用户打断并 resume 注入消息",
                                "source": "user",
                            }
                        )
                    current_prompt = user_msg
                    current_session = result.session_id
                    user_injects += 1
                    resume_goals_after_user = not chat_only
                    continue
                if result.user_aborted and not result.session_id:
                    if on_event:
                        on_event(
                            {
                                "kind": "error",
                                "text": "用户注入失败：尚无 session，无法 resume",
                                "source": "user",
                            }
                        )
                    # 阶段内：丢弃注入，不因注入失败把整段标失败/改状态
                    if not chat_only:
                        resume_goals_after_user = False
                        current_prompt = prompt
                        continue
                    break

                if (
                    result.observer_aborted
                    and result.session_id
                    and observer is not None
                    and observer.enabled
                    and intervenes < max_interrupts
                    and (result.observer_message or "").strip()
                ):
                    if on_event:
                        on_event(
                            {
                                "kind": "system",
                                "text": (
                                    "Observer 打断并 resume 注入纠偏"
                                    + (
                                        f"（{result.observer_reason}）"
                                        if result.observer_reason
                                        else ""
                                    )
                                ),
                            }
                        )
                    current_prompt = result.observer_message.strip()
                    current_session = result.session_id
                    intervenes += 1
                    resume_goals_after_user = False
                    continue

                # Observer 未续跑时，消费排队中的用户消息
                pending_msg = None
                if handle is not None:
                    with handle.lock:
                        pending_msg = (handle.pending_message or "").strip() or None
                if pending_msg and result.session_id:
                    if handle is not None:
                        with handle.lock:
                            if (handle.pending_message or "").strip() == pending_msg:
                                handle.pending_message = None
                    if on_event:
                        on_event(
                            {
                                "kind": "system",
                                "text": "用户消息已排队，resume 注入",
                                "source": "user",
                            }
                        )
                    current_prompt = pending_msg
                    current_session = result.session_id
                    user_injects += 1
                    resume_goals_after_user = not chat_only
                    continue

                # 用户对话轮结束：阶段内自动续跑原任务，避免提前收尾改漏洞状态
                if (
                    resume_goals_after_user
                    and not chat_only
                    and result.session_id
                    and not result.cancelled
                ):
                    resume_goals_after_user = False
                    if on_event:
                        on_event(
                            {
                                "kind": "system",
                                "text": "用户消息已处理，继续原任务",
                                "source": "user",
                            }
                        )
                    current_prompt = _CONTINUE_AFTER_USER_PROMPT
                    current_session = result.session_id
                    continue

                # 429 限流：不判失败，休眠后继续（有 session 则 resume）
                if (
                    _is_codex_rate_limited(result)
                    and rate_limit_retries < _RATE_LIMIT_MAX_RETRIES
                ):
                    resume_goals_after_user = False
                    rate_limit_retries += 1
                    if on_event:
                        on_event(
                            {
                                "kind": "system",
                                "text": (
                                    f"检测到 API 429 Too Many Requests，"
                                    f"休眠 {_RATE_LIMIT_SLEEP_SEC}s 后继续"
                                    f"（{rate_limit_retries}/{_RATE_LIMIT_MAX_RETRIES}）"
                                ),
                            }
                        )
                    slept = _interruptible_sleep(
                        _RATE_LIMIT_SLEEP_SEC, cancel_event
                    )
                    # 休眠不计入阶段工作预算
                    overall_deadline += max(0.0, slept)
                    if cancel_event is not None and cancel_event.is_set():
                        result.cancelled = True
                        result.returncode = 130
                        result.stdout = "\n".join(merged_stdout)
                        result.stderr = "\n".join(merged_stderr)
                        return _stamp_tokens(result)
                    if result.session_id:
                        current_session = result.session_id
                        current_prompt = _RATE_LIMIT_RESUME_PROMPT
                    else:
                        current_session = None
                        current_prompt = prompt
                    continue

                break

            result.stdout = "\n".join(merged_stdout) if merged_stdout else result.stdout
            result.stderr = "\n".join(merged_stderr) if merged_stderr else result.stderr

            # 用户取消：不再进入 conclude，尽快退出
            if result.cancelled or (cancel_event is not None and cancel_event.is_set()):
                result.cancelled = True
                return _stamp_tokens(result)

            # Observer / 用户打断若未再续跑（无 message / 无 session），不走 conclude
            if (result.observer_aborted or result.user_aborted) and not result.loop_aborted:
                return _stamp_tokens(result)

            should_conclude = False
            if conclude_prompt and result.session_id:
                if needs_conclude is not None:
                    should_conclude = needs_conclude(result)
                else:
                    should_conclude = (
                        result.timed_out or result.loop_aborted or result.returncode != 0
                    )
                # 墙钟超时 / 死循环中止时强制收尾，避免 needs_conclude 跳过
                if result.timed_out or result.loop_aborted:
                    should_conclude = True

            if should_conclude and conclude_prompt and result.session_id:
                if on_event:
                    if result.loop_aborted:
                        on_event(
                            {
                                "kind": "system",
                                "text": (
                                    f"检测到 commentary 死循环（{result.loop_reason}），"
                                    "中止并立刻接续 conclude 收尾"
                                ),
                            }
                        )
                    elif result.timed_out:
                        on_event(
                            {
                                "kind": "system",
                                "text": (
                                    "首轮因 timeout 结束，立刻接续 conclude 收尾"
                                ),
                            }
                        )
                    else:
                        on_event(
                            {
                                "kind": "system",
                                "text": (
                                    f"首轮未干净结束（exit={result.returncode}），"
                                    "进入 conclude 收尾"
                                ),
                            }
                        )
                # conclude 用独立预算（默认 1800s），不与首轮 overall_deadline 抢时间。
                # 否则首轮耗尽后 min(conclude, 剩余墙钟) 会落到 floor=60s。
                conclude_budget = max(
                    60, int(conclude_timeout or settings.codex_timeout_conclude)
                )
                conclude_deadline = time.time() + conclude_budget
                conclude_remaining = conclude_budget
                conclude_rl = 0
                current_conclude_prompt = conclude_prompt
                conclude_resume_after_user = False
                while True:
                    conclude = self._execute(
                        current_conclude_prompt,
                        cwd=cwd,
                        timeout=conclude_remaining,
                        log_path=log_path.with_suffix(".conclude.log") if log_path else None,
                        session_id=result.session_id,
                        on_event=on_event,
                        on_session=on_session,
                        stream_label=f"{stream_label}:conclude",
                        cancel_event=cancel_event,
                        llm=llm,
                        active=handle,
                        mcp_allowlist=mcp_allowlist,
                    )
                    _accumulate_tokens(conclude)
                    if conclude.cancelled or (
                        cancel_event is not None and cancel_event.is_set()
                    ):
                        result.cancelled = True
                        result.returncode = 130
                        return _stamp_tokens(result)
                    # conclude 中用户打断 / 排队消息 → 继续 resume
                    conclude_user = ""
                    if conclude.user_aborted:
                        conclude_user = (conclude.user_message or "").strip()
                    if handle is not None:
                        with handle.lock:
                            pending = (handle.pending_message or "").strip()
                            if pending:
                                conclude_user = pending
                                handle.pending_message = None
                    if conclude_user and (conclude.session_id or result.session_id):
                        if on_event:
                            on_event(
                                {
                                    "kind": "system",
                                    "text": "用户打断 conclude 并注入消息",
                                    "source": "user",
                                }
                            )
                        current_conclude_prompt = conclude_user
                        conclude_resume_after_user = not chat_only
                        conclude_remaining = max(
                            60, int(conclude_deadline - time.time())
                        )
                        if time.time() >= conclude_deadline:
                            break
                        continue
                    if (
                        conclude_resume_after_user
                        and not chat_only
                        and (conclude.session_id or result.session_id)
                    ):
                        conclude_resume_after_user = False
                        if on_event:
                            on_event(
                                {
                                    "kind": "system",
                                    "text": "用户消息已处理，继续 conclude",
                                    "source": "user",
                                }
                            )
                        current_conclude_prompt = conclude_prompt
                        conclude_remaining = max(
                            60, int(conclude_deadline - time.time())
                        )
                        if time.time() >= conclude_deadline:
                            break
                        continue
                    if (
                        _is_codex_rate_limited(conclude)
                        and conclude_rl < _RATE_LIMIT_MAX_RETRIES
                    ):
                        conclude_resume_after_user = False
                        conclude_rl += 1
                        if on_event:
                            on_event(
                                {
                                    "kind": "system",
                                    "text": (
                                        f"conclude 遇到 API 429，休眠 "
                                        f"{_RATE_LIMIT_SLEEP_SEC}s 后继续"
                                        f"（{conclude_rl}/{_RATE_LIMIT_MAX_RETRIES}）"
                                    ),
                                }
                            )
                        slept = _interruptible_sleep(
                            _RATE_LIMIT_SLEEP_SEC, cancel_event
                        )
                        # 休眠不计入 conclude 工作预算
                        conclude_deadline += max(0.0, slept)
                        if cancel_event is not None and cancel_event.is_set():
                            result.cancelled = True
                            result.returncode = 130
                            return _stamp_tokens(result)
                        conclude_remaining = max(
                            60, int(conclude_deadline - time.time())
                        )
                        if time.time() >= conclude_deadline:
                            break
                        continue
                    break
                # 收尾优先采用其产物；session 保持首轮/预置
                merged = CodexResult(
                    returncode=conclude.returncode if not conclude.timed_out else result.returncode,
                    stdout=result.stdout + "\n" + conclude.stdout,
                    stderr=result.stderr + "\n" + conclude.stderr,
                    session_id=result.session_id,
                    timed_out=result.timed_out and conclude.timed_out,
                    last_message=conclude.last_message or result.last_message,
                    last_message_path=conclude.last_message_path or result.last_message_path,
                    stderr_snapshot=conclude.stderr_snapshot or result.stderr_snapshot,
                    agent_text="\n".join(
                        x for x in (result.agent_text, conclude.agent_text) if x
                    ),
                    loop_aborted=result.loop_aborted or conclude.loop_aborted,
                    loop_reason=conclude.loop_reason or result.loop_reason,
                    cancelled=conclude.cancelled,
                    observer_aborted=False,
                    user_aborted=False,
                )
                # 若收尾写出了可用正文，用收尾的 exit；否则保留首轮失败码便于上层诊断
                if conclude.returncode == 0 and (conclude.last_message or conclude.agent_text):
                    if not conclude.loop_aborted:
                        merged.returncode = 0
                        merged.timed_out = False
                return _stamp_tokens(merged)

            return _stamp_tokens(result)
        finally:
            if vuln_id is not None:
                with self._lock:
                    if self._active_by_vuln.get(vuln_id) is handle:
                        del self._active_by_vuln[vuln_id]

    def _execute(
        self,
        prompt: str,
        *,
        cwd: Path,
        timeout: int,
        log_path: Path | None,
        session_id: str | None,
        on_event: Callable[[dict[str, Any]], None] | None,
        on_session: Callable[[str], None] | None = None,
        stream_label: str = "codex",
        cancel_event: threading.Event | None = None,
        observer: ObserverConfig | None = None,
        observer_interrupts_remaining: int = 0,
        llm: ResolvedLlm | None = None,
        active: _ActiveRun | None = None,
        mcp_allowlist: Sequence[str] | None = None,
    ) -> CodexResult:
        cwd.mkdir(parents=True, exist_ok=True)
        out_file = cwd / f".codex_last_message_{stream_label.replace(':', '_')}.txt"
        if out_file.exists():
            try:
                out_file.unlink()
            except OSError:
                pass

        cmd = _build_cmd(
            prompt,
            cwd,
            session_id,
            output_file=out_file,
            llm=llm,
            mcp_allowlist=mcp_allowlist,
        )
        if on_event and not session_id:
            from .codex_mcp import describe_mcp_allowlist

            on_event(
                {
                    "kind": "system",
                    "text": describe_mcp_allowlist(mcp_allowlist),
                }
            )
        env = os.environ.copy()
        if llm is not None and (llm.api_key or "").strip():
            env_key = (llm.env_key or "OPENAI_API_KEY").strip() or "OPENAI_API_KEY"
            env[env_key] = llm.api_key.strip()
        started = time.time()
        # resume 时 rollout 已有历史用量；本轮只用 delta，避免与上一轮叠加重复
        usage_baseline = (
            _read_rollout_total_usage(session_id) if session_id else None
        )
        state = _StreamState()
        if active is not None:
            with active.lock:
                active.state = state
                if session_id:
                    active.session_id = session_id
        watchdog: CommentaryLoopWatchdog | None = None
        if settings.codex_loop_watchdog:
            watchdog = CommentaryLoopWatchdog(
                max_think_tags_per_message=settings.codex_loop_max_think_tags,
                max_repeated_segments=settings.codex_loop_max_repeated_segments,
                max_stale_agent_messages=settings.codex_loop_max_stale_agent_messages,
                max_near_duplicate_messages=settings.codex_loop_max_near_duplicate_messages,
            )
        observer_runtime: ObserverRuntime | None = None
        if observer is not None and observer.enabled and observer_interrupts_remaining > 0:
            if isinstance(observer, DockerObserverConfig):
                observer_runtime = DockerObserverRuntime(
                    observer,
                    state,
                    on_event=on_event,
                    interrupts_remaining=observer_interrupts_remaining,
                )
            else:
                observer_runtime = PocObserverRuntime(
                    observer,
                    state,
                    on_event=on_event,
                    interrupts_remaining=observer_interrupts_remaining,
                )

        def _on_session(sid: str) -> None:
            if sid and not state.found_session:
                state.found_session.append(sid)
                if active is not None:
                    with active.lock:
                        active.session_id = sid
                if on_session:
                    try:
                        on_session(sid)
                    except Exception:  # noqa: BLE001
                        pass

        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=str(cwd),
            env=env,
            bufsize=1,
            start_new_session=True,
        )
        with self._lock:
            self._active_procs.append(proc)
        assert proc.stdout and proc.stderr
        t_out = threading.Thread(
            target=_pump_jsonl,
            args=(proc.stdout, state, on_event, _on_session, watchdog, observer_runtime),
            daemon=True,
        )
        t_err = threading.Thread(
            target=_pump_stderr,
            args=(proc.stderr, state, _on_session),
            daemon=True,
        )
        t_out.start()
        t_err.start()

        timed_out = False
        loop_aborted = False
        observer_aborted = False
        user_aborted = False
        cancelled = False
        deadline = started + timeout
        try:
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    _kill_process_tree(proc)
                    break
                if state.abort_event.is_set():
                    if state.user_aborted:
                        user_aborted = True
                    elif state.observer_aborted:
                        observer_aborted = True
                    else:
                        loop_aborted = True
                    _kill_process_tree(proc)
                    break
                if proc.poll() is not None:
                    break
                remaining = deadline - time.time()
                if remaining <= 0:
                    timed_out = True
                    _kill_process_tree(proc)
                    break
                # 短等 abort / cancel；超时则继续轮询
                if cancel_event is not None:
                    cancel_event.wait(timeout=min(0.5, remaining))
                else:
                    state.abort_event.wait(timeout=min(0.5, remaining))
        finally:
            state.proc_exited = True
            if active is not None:
                with active.lock:
                    if active.state is state:
                        active.state = None
            with self._lock:
                if proc in self._active_procs:
                    self._active_procs.remove(proc)

        t_out.join(timeout=2)
        t_err.join(timeout=2)

        stdout = "".join(state.stdout_chunks)
        stderr = state.stderr_snapshot or "".join(state.stderr_chunks)
        loop_reason = state.loop_reason
        observer_reason = state.observer_reason
        observer_message = state.observer_message
        user_message = state.user_message
        if loop_aborted:
            diag = stderr[-_STDERR_DIAG_LIMIT:] if stderr else "(empty stderr)"
            stderr += (
                f"\n[autopoc] aborted commentary loop: {loop_reason}\n"
                f"[autopoc] stderr_tail: {diag}\n"
            )
        if observer_aborted:
            diag = stderr[-_STDERR_DIAG_LIMIT:] if stderr else "(empty stderr)"
            stderr += (
                f"\n[autopoc] observer interrupt: {observer_reason}\n"
                f"[autopoc] stderr_tail: {diag}\n"
            )
        if user_aborted:
            diag = stderr[-_STDERR_DIAG_LIMIT:] if stderr else "(empty stderr)"
            stderr += (
                "\n[autopoc] user interrupt\n"
                f"[autopoc] stderr_tail: {diag}\n"
            )
            if on_event:
                on_event(
                    {
                        "kind": "system",
                        "text": "用户打断当前 Codex 轮次",
                        "source": "user",
                    }
                )
        if cancelled:
            diag = stderr[-_STDERR_DIAG_LIMIT:] if stderr else "(empty stderr)"
            stderr += (
                "\n[autopoc] cancelled by user\n"
                f"[autopoc] stderr_tail: {diag}\n"
            )
            if on_event:
                on_event({"kind": "system", "text": "已取消（用户停止）"})
        if timed_out:
            diag = stderr[-_STDERR_DIAG_LIMIT:] if stderr else "(empty stderr)"
            stderr += (
                f"\n[autopoc] timed out after {timeout}s\n"
                f"[autopoc] stderr_tail: {diag}\n"
            )
            if on_event:
                on_event({"kind": "error", "text": f"timed out after {timeout}s"})

        last_message = ""
        if out_file.exists():
            try:
                last_message = out_file.read_text(encoding="utf-8")
            except OSError:
                last_message = ""

        agent_text = "\n".join(state.agent_parts) or extract_agent_text_from_jsonl(stdout)
        # 预置 session 直接信任；首轮优先 thread.started，再 stderr
        if session_id:
            final_session = session_id
        else:
            final_session = (
                state.found_session[0] if state.found_session else None
            ) or extract_session(stderr, stdout)

        if cancelled:
            rc = 130
        elif timed_out:
            rc = 124
        elif loop_aborted:
            rc = 125
        elif observer_aborted or user_aborted:
            rc = 126
        else:
            rc = proc.returncode if proc.returncode is not None else 0
        if timed_out and proc.returncode in (137, -9):
            rc = 124

        tokens_input = int(state.tokens_input or 0)
        tokens_output = int(state.tokens_output or 0)
        tokens_cached = int(state.tokens_cached or 0)
        # 优先用 session rollout 的 total_token_usage delta：
        # 1) timeout/kill 时 --json 常无 turn.completed，stream 为 0；
        # 2) resume/conclude 的 turn.completed.usage 往往是会话累计值，
        #    若与上一轮 stream 相加会重复计量。
        if final_session:
            recovered = _usage_delta(
                _read_rollout_total_usage(final_session), usage_baseline
            )
            if recovered is not None:
                tokens_input, tokens_output, tokens_cached = recovered
                if on_event and not (state.tokens_input or state.tokens_output):
                    on_event(
                        {
                            "kind": "tokens",
                            "input": tokens_input,
                            "output": tokens_output,
                            "cached": tokens_cached,
                            "total": tokens_input + tokens_output,
                            "source": "rollout",
                        }
                    )

        result = CodexResult(
            returncode=rc,
            stdout=stdout,
            stderr=stderr,
            session_id=final_session,
            timed_out=timed_out,
            last_message=last_message,
            last_message_path=out_file if last_message else None,
            stderr_snapshot=state.stderr_snapshot,
            agent_text=agent_text,
            loop_aborted=loop_aborted,
            loop_reason=loop_reason,
            cancelled=cancelled,
            observer_aborted=observer_aborted,
            observer_reason=observer_reason,
            observer_message=observer_message,
            user_aborted=user_aborted,
            user_message=user_message,
            tokens_input=tokens_input,
            tokens_output=tokens_output,
            tokens_cached=tokens_cached,
            tokens_total=tokens_input + tokens_output,
        )
        if observer_runtime is not None:
            # Wait for in-flight Observer LLM reviews to finish accounting
            # (proxy/local models often exceed 5s; continue still burns tokens).
            for _ in range(120):
                inflight = bool(getattr(observer_runtime, "_review_inflight", False))
                if not inflight:
                    break
                time.sleep(0.5)
            result.tokens_observer_input = int(
                getattr(observer_runtime, "tokens_input", 0) or 0
            )
            result.tokens_observer_output = int(
                getattr(observer_runtime, "tokens_output", 0) or 0
            )
            result.tokens_observer_cached = int(
                getattr(observer_runtime, "tokens_cached", 0) or 0
            )
            result.tokens_observer_total = int(
                getattr(observer_runtime, "tokens_total", 0) or 0
            )
            if (
                result.tokens_observer_total <= 0
                and (result.tokens_observer_input or result.tokens_observer_output)
            ):
                result.tokens_observer_total = (
                    result.tokens_observer_input + result.tokens_observer_output
                )

        if log_path:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            elapsed = time.time() - started
            # 命令回显去掉 prompt 正文，避免日志膨胀；凭据只以 env_key 名出现
            safe_cmd = " ".join(cmd[:-1]) + " <prompt>"
            log_path.write_text(
                "\n".join(
                    [
                        f"# cmd: {safe_cmd}",
                        f"# cwd: {cwd}",
                        f"# elapsed_sec: {elapsed:.1f}",
                        f"# returncode: {result.returncode}",
                        f"# session: {result.session_id}",
                        f"# timed_out: {result.timed_out}",
                        f"# loop_aborted: {result.loop_aborted}",
                        f"# loop_reason: {result.loop_reason or ''}",
                        f"# observer_aborted: {result.observer_aborted}",
                        f"# observer_reason: {result.observer_reason or ''}",
                        f"# last_message_file: {out_file}",
                        "",
                        "## STDERR",
                        result.stderr,
                        "",
                        "## LAST MESSAGE",
                        result.last_message or "(empty)",
                        "",
                        "## STDOUT (jsonl)",
                        result.stdout,
                    ]
                ),
                encoding="utf-8",
            )
        return result


codex_runner = CodexRunner()
