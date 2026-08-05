"""网页一键复现：解析 PoC argparse 参数并在本机执行 Python 脚本。"""

from __future__ import annotations

import ast
import os
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..config import settings

_IS_WIN = sys.platform == "win32"
_POC_SKIP_DIRS = frozenset({"logs", "__pycache__", ".git", "node_modules", "_memory"})

_HOST_ARG_NAMES = frozenset({"host", "ip"})
_PORT_ARG_NAMES = frozenset({"port"})


def list_python_pocs(poc_root: Path) -> list[Path]:
    """列出 poc 目录下可运行的 .py 脚本（排除跳过目录与隐藏文件）。"""
    if not poc_root.is_dir():
        return []
    root = poc_root.resolve()
    out: list[Path] = []
    for p in sorted(root.rglob("*.py")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root).parts
        if any(part in _POC_SKIP_DIRS for part in rel_parts):
            continue
        if p.name.startswith("."):
            continue
        out.append(p)
    return out


def resolve_poc_script(poc_root: Path, script: str) -> Path:
    """校验 script 相对路径落在 poc_root 内且为已登记的 .py。"""
    root = poc_root.resolve()
    rel = script.lstrip("/").replace("\\", "/")
    if not rel or ".." in Path(rel).parts:
        raise ValueError("非法脚本路径")
    target = (root / rel).resolve()
    if not str(target).startswith(str(root)):
        raise ValueError("脚本路径越界")
    if target.suffix.lower() != ".py" or not target.is_file():
        raise ValueError("脚本不存在或不是 Python 文件")
    allowed = {p.resolve() for p in list_python_pocs(root)}
    if target not in allowed:
        raise ValueError("脚本不在可运行列表中")
    return target


def _literal(node: ast.AST | None) -> Any:
    if node is None:
        return None
    try:
        return ast.literal_eval(node)
    except Exception:  # noqa: BLE001
        if isinstance(node, ast.Name):
            if node.id == "True":
                return True
            if node.id == "False":
                return False
            if node.id == "None":
                return None
        return None


def _type_name(node: ast.AST | None) -> str | None:
    if node is None:
        return None
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _dest_from_flags(flags: list[str], dest: str | None) -> str:
    if dest:
        return dest
    for flag in flags:
        if flag.startswith("--"):
            return flag[2:].replace("-", "_")
    for flag in flags:
        if flag.startswith("-") and not flag.startswith("--"):
            return flag.lstrip("-").replace("-", "_")
    return flags[0].lstrip("-").replace("-", "_") if flags else "arg"


def _parse_add_argument(call: ast.Call) -> dict[str, Any] | None:
    flags: list[str] = []
    for arg in call.args:
        val = _literal(arg)
        if isinstance(val, str):
            flags.append(val)
    if not flags:
        return None

    kwargs: dict[str, Any] = {}
    for kw in call.keywords:
        if not kw.arg:
            continue
        if kw.arg == "type":
            kwargs["type"] = _type_name(kw.value)
        elif kw.arg == "choices":
            choices = _literal(kw.value)
            if isinstance(choices, (list, tuple)):
                kwargs["choices"] = [str(c) for c in choices]
        else:
            kwargs[kw.arg] = _literal(kw.value)

    positional = not any(f.startswith("-") for f in flags)
    action = kwargs.get("action")
    arg_type = "str"
    if action in ("store_true", "store_false"):
        arg_type = "bool"
    else:
        t = kwargs.get("type")
        if t in ("int", "float", "str"):
            arg_type = t

    required = bool(kwargs.get("required", False))
    if positional:
        required = kwargs.get("nargs") not in ("?", "*", "+") and "default" not in kwargs

    default = kwargs.get("default")
    if arg_type == "bool":
        if action == "store_true":
            default = False if default is None else bool(default)
        elif action == "store_false":
            default = True if default is None else bool(default)

    name = _dest_from_flags(flags, kwargs.get("dest") if isinstance(kwargs.get("dest"), str) else None)
    help_text = kwargs.get("help")
    if help_text is not None:
        help_text = str(help_text)

    return {
        "name": name,
        "flags": flags,
        "positional": positional,
        "required": required,
        "arg_type": arg_type,
        "default": default,
        "help": help_text,
        "choices": kwargs.get("choices"),
        "action": action,
    }


def parse_argparse_script(path: Path) -> tuple[str | None, list[dict[str, Any]], bool]:
    """AST 解析脚本中的 ArgumentParser description 与 add_argument。

    返回 (description, args, parse_ok)。解析失败时 args=[]、parse_ok=False。
    """
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(source, filename=str(path))
    except Exception:  # noqa: BLE001
        return None, [], False

    description: str | None = None
    args: list[dict[str, Any]] = []
    seen: set[str] = set()

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        # ArgumentParser(...)
        is_parser = False
        if isinstance(func, ast.Attribute) and func.attr == "ArgumentParser":
            is_parser = True
        elif isinstance(func, ast.Name) and func.id == "ArgumentParser":
            is_parser = True
        if is_parser and description is None:
            for kw in node.keywords:
                if kw.arg == "description":
                    val = _literal(kw.value)
                    if isinstance(val, str):
                        description = val
            continue

        # *.add_argument(...)
        if isinstance(func, ast.Attribute) and func.attr == "add_argument":
            parsed = _parse_add_argument(node)
            if not parsed:
                continue
            if parsed["name"] in seen:
                continue
            seen.add(parsed["name"])
            args.append(parsed)

    return description, args, True


def build_suggested_defaults(
    target_url: str | None,
    host_port: int | None = None,
) -> dict[str, str]:
    """根据靶场地址生成通用参数建议值（按参数名匹配）。"""
    suggested: dict[str, str] = {}
    if not target_url:
        return suggested
    suggested["url"] = target_url
    suggested["target"] = target_url
    suggested["target_url"] = target_url

    parsed = urlparse(target_url)
    host = parsed.hostname or ""
    if host:
        for name in _HOST_ARG_NAMES:
            suggested[name] = host
    port = host_port or parsed.port
    if port:
        for name in _PORT_ARG_NAMES:
            suggested[name] = str(port)
    return suggested


def _preferred_flag(flags: list[str], positional: bool) -> str | None:
    if positional:
        return None
    for f in flags:
        if f.startswith("--"):
            return f
    for f in flags:
        if f.startswith("-"):
            return f
    return flags[0] if flags else None


def prefer_cli_flag(flags: list[str]) -> str | None:
    """从 argparse flags 中选一个展示/调用用选项；优先长选项（--url 优于 -u）。"""
    opts = [f for f in flags if isinstance(f, str) and f.startswith("-")]
    if not opts:
        return None
    for f in opts:
        if f.startswith("--"):
            return f
    return opts[0]


def flag_args_to_argv(flag_args: dict[str, Any] | None) -> list[str]:
    """将 MCP 风格的 {\"--url\": \"http://x\", \"--check\": true} 转为 argv 片段。

    键必须以 ``-`` 开头；值为 true 时只追加 flag；false / None / \"\" 跳过。
    """
    if not flag_args:
        return []
    out: list[str] = []
    for key, raw in flag_args.items():
        flag = str(key).strip()
        if not flag.startswith("-"):
            raise ValueError(f"参数键必须是 CLI flag（以 - 开头）: {key!r}")
        if raw is False or raw is None or raw == "":
            continue
        if raw is True:
            out.append(flag)
            continue
        out.extend([flag, str(raw)])
    return out


def build_command(
    script_rel: str,
    arg_metas: list[dict[str, Any]],
    values: dict[str, Any],
    extra_args: list[str] | None = None,
) -> list[str]:
    """根据元数据与用户填写值组装 python3 argv（不含可执行文件）。"""
    cmd = ["python3", script_rel]
    for meta in arg_metas:
        name = meta["name"]
        if name not in values:
            continue
        raw = values[name]
        if raw is None or raw == "":
            continue
        flag = _preferred_flag(meta.get("flags") or [], bool(meta.get("positional")))
        arg_type = meta.get("arg_type") or "str"
        action = meta.get("action")

        if arg_type == "bool":
            truthy = raw in (True, "true", "True", "1", 1)
            if action == "store_false":
                # store_false：默认 True，传 flag 表示关闭
                if not truthy and flag:
                    cmd.append(flag)
            else:
                if truthy and flag:
                    cmd.append(flag)
            continue

        text = str(raw)
        if meta.get("positional") or not flag:
            cmd.append(text)
        else:
            cmd.extend([flag, text])

    if extra_args:
        cmd.extend(str(a) for a in extra_args if str(a).strip())
    return cmd


def _subprocess_group_kwargs() -> dict[str, Any]:
    if _IS_WIN:
        return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def _kill_process_tree(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is not None:
        return
    pid = proc.pid
    if _IS_WIN:
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        except OSError:
            try:
                proc.terminate()
            except Exception:  # noqa: BLE001
                pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except Exception:  # noqa: BLE001
                pass
        return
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


def prepare_poc_command(
    poc_root: Path,
    script: str,
    args: dict[str, Any] | None = None,
    extra_args: list[str] | None = None,
) -> tuple[Path, str, list[str]]:
    """校验脚本并组装命令，返回 (poc_root, script_rel, command)。"""
    root = poc_root.resolve()
    target = resolve_poc_script(root, script)
    rel = str(target.relative_to(root)).replace("\\", "/")
    _, arg_metas, parse_ok = parse_argparse_script(target)
    values = dict(args or {})
    if not parse_ok:
        arg_metas = []
    command = build_command(rel, arg_metas, values, extra_args)
    return root, rel, command


def iter_poc_events(
    poc_root: Path,
    script: str,
    args: dict[str, Any] | None = None,
    extra_args: list[str] | None = None,
    timeout: int | None = None,
) -> Iterator[dict[str, Any]]:
    """执行 PoC 并以事件流产出输出（start / stdout / stderr / done / error）。

    启用代理池时：若判定为代理网络不可达，最多再重试 MAX_PROXY_RETRIES 次并换代理；
    仍失败则明确返回「代理网络不可达」。
    """
    import queue
    import threading

    from ..models import SessionLocal
    from .proxy_pool import (
        MAX_PROXY_RETRIES,
        is_proxy_unreachable_failure,
        pick_proxy,
        poc_proxy_active,
        proxy_env_for,
        proxy_unreachable_message,
        redact_proxy_url,
    )

    try:
        root, rel, command = prepare_poc_command(poc_root, script, args, extra_args)
    except ValueError as exc:
        yield {"type": "error", "message": str(exc)}
        return

    timeout_s = timeout if timeout is not None else settings.poc_run_timeout
    overall_started = time.monotonic()
    max_len = 200_000
    total_out = 0

    tried_proxies: set[str] = set()
    proxy_enabled = False
    try:
        with SessionLocal() as db:
            proxy_enabled = poc_proxy_active(db)
    except Exception:  # noqa: BLE001
        proxy_enabled = False

    max_attempts = (1 + MAX_PROXY_RETRIES) if proxy_enabled else 1
    last_proxy_label: str | None = None
    last_exit: int | None = None
    last_timed_out = False
    attempt_stdout = ""
    attempt_stderr = ""

    for attempt in range(1, max_attempts + 1):
        proxy_url: str | None = None
        proxy_label: str | None = None
        if proxy_enabled:
            try:
                with SessionLocal() as db:
                    proxy_url = pick_proxy(db, exclude=tried_proxies)
                if proxy_url:
                    tried_proxies.add(proxy_url)
                    proxy_label = redact_proxy_url(proxy_url)
                    last_proxy_label = proxy_label
            except Exception:  # noqa: BLE001
                proxy_url = None
                proxy_label = None

        start_ev: dict[str, Any] = {
            "type": "start",
            "script": rel,
            "command": command,
            "attempt": attempt,
            "max_attempts": max_attempts,
        }
        if proxy_label:
            start_ev["proxy"] = proxy_label
        yield start_ev

        if attempt > 1 and proxy_label:
            yield {
                "type": "stderr",
                "text": (
                    f"[代理] 切换代理重试 ({attempt - 1}/{MAX_PROXY_RETRIES})："
                    f"{proxy_label}\n"
                ),
            }

        env = {**os.environ, "PYTHONUNBUFFERED": "1", "PYTHONIOENCODING": "utf-8"}
        if proxy_url:
            env.update(proxy_env_for(proxy_url, env))

        attempt_started = time.monotonic()
        attempt_stdout_parts: list[str] = []
        attempt_stderr_parts: list[str] = []

        proc = subprocess.Popen(
            command,
            cwd=str(root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            env=env,
            **_subprocess_group_kwargs(),
        )

        q: queue.Queue[tuple[str, str | None]] = queue.Queue()

        def _reader(stream: Any, kind: str) -> None:
            try:
                while True:
                    line = stream.readline()
                    if line == "":
                        break
                    q.put((kind, line))
            except Exception:  # noqa: BLE001
                pass
            finally:
                q.put((kind, None))

        assert proc.stdout is not None and proc.stderr is not None
        threading.Thread(target=_reader, args=(proc.stdout, "stdout"), daemon=True).start()
        threading.Thread(target=_reader, args=(proc.stderr, "stderr"), daemon=True).start()

        ended = {"stdout": False, "stderr": False}
        timed_out = False

        while not (ended["stdout"] and ended["stderr"]):
            if not timed_out and (time.monotonic() - attempt_started) > timeout_s:
                timed_out = True
                _kill_process_tree(proc)
                msg = f"[超时] 执行超过 {timeout_s}s，已终止进程\n"
                attempt_stderr_parts.append(msg)
                if total_out < max_len:
                    yield {"type": "stderr", "text": msg}
                    total_out += len(msg)

            try:
                kind, data = q.get(timeout=0.15)
            except queue.Empty:
                if proc.poll() is not None and q.empty():
                    continue
                continue

            if data is None:
                ended[kind] = True
                continue

            if kind == "stdout":
                attempt_stdout_parts.append(data)
            else:
                attempt_stderr_parts.append(data)

            if total_out >= max_len:
                continue
            chunk = data
            if total_out + len(chunk) > max_len:
                chunk = chunk[: max_len - total_out] + "\n…(output truncated)\n"
            total_out += len(chunk)
            yield {"type": kind, "text": chunk}

        exit_code = proc.poll()
        if exit_code is None:
            try:
                exit_code = proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                _kill_process_tree(proc)
                exit_code = proc.poll()

        attempt_stdout = "".join(attempt_stdout_parts)
        attempt_stderr = "".join(attempt_stderr_parts)
        last_exit = exit_code
        last_timed_out = timed_out

        success = exit_code == 0 and not timed_out
        if success:
            duration_ms = int((time.monotonic() - overall_started) * 1000)
            yield {
                "type": "done",
                "script": rel,
                "command": command,
                "exit_code": exit_code,
                "duration_ms": duration_ms,
                "timed_out": False,
                "proxy": proxy_label,
                "proxy_unreachable": False,
                "attempt": attempt,
            }
            return

        should_retry = (
            proxy_enabled
            and attempt < max_attempts
            and is_proxy_unreachable_failure(
                attempt_stdout,
                attempt_stderr,
                timed_out=timed_out,
                exit_code=exit_code,
                used_proxy=bool(proxy_url),
            )
        )
        if should_retry:
            yield {
                "type": "stderr",
                "text": (
                    f"[代理] {proxy_label or '当前代理'} 疑似不可达"
                    f"（exit={exit_code}{'，超时' if timed_out else ''}），"
                    f"准备重试…\n"
                ),
            }
            continue

        # 非代理问题，或已用尽重试
        proxy_unreachable = False
        if proxy_enabled and is_proxy_unreachable_failure(
            attempt_stdout,
            attempt_stderr,
            timed_out=timed_out,
            exit_code=exit_code,
            used_proxy=bool(proxy_url) or bool(tried_proxies),
        ):
            proxy_unreachable = True
            msg = proxy_unreachable_message(
                attempts=attempt,
                last_proxy_label=last_proxy_label,
            )
            yield {"type": "stderr", "text": msg}

        duration_ms = int((time.monotonic() - overall_started) * 1000)
        yield {
            "type": "done",
            "script": rel,
            "command": command,
            "exit_code": exit_code if exit_code is not None else 1,
            "duration_ms": duration_ms,
            "timed_out": timed_out,
            "proxy": proxy_label,
            "proxy_unreachable": proxy_unreachable,
            "attempt": attempt,
        }
        return

    # 理论上不会走到这里；兜底
    msg = proxy_unreachable_message(
        attempts=max_attempts,
        last_proxy_label=last_proxy_label,
    )
    yield {"type": "stderr", "text": msg}
    yield {
        "type": "done",
        "script": rel,
        "command": command,
        "exit_code": last_exit if last_exit is not None else 1,
        "duration_ms": int((time.monotonic() - overall_started) * 1000),
        "timed_out": last_timed_out,
        "proxy": last_proxy_label,
        "proxy_unreachable": True,
        "attempt": max_attempts,
    }


def run_poc_script(
    poc_root: Path,
    script: str,
    args: dict[str, Any] | None = None,
    extra_args: list[str] | None = None,
    timeout: int | None = None,
) -> dict[str, Any]:
    """同步执行 PoC（收集流式事件），兼容非流式调用。"""
    stdout_parts: list[str] = []
    stderr_parts: list[str] = []
    result: dict[str, Any] = {
        "script": script,
        "command": [],
        "stdout": "",
        "stderr": "",
        "exit_code": None,
        "duration_ms": 0,
        "timed_out": False,
        "proxy": None,
        "proxy_unreachable": False,
        "attempt": 1,
    }
    for ev in iter_poc_events(poc_root, script, args, extra_args, timeout):
        kind = ev.get("type")
        if kind == "start":
            result["script"] = ev["script"]
            result["command"] = ev["command"]
            if ev.get("proxy"):
                result["proxy"] = ev["proxy"]
            if ev.get("attempt") is not None:
                result["attempt"] = ev["attempt"]
        elif kind == "stdout":
            stdout_parts.append(ev.get("text") or "")
        elif kind == "stderr":
            stderr_parts.append(ev.get("text") or "")
        elif kind == "done":
            result.update(
                {
                    "script": ev["script"],
                    "command": ev["command"],
                    "exit_code": ev["exit_code"],
                    "duration_ms": ev["duration_ms"],
                    "timed_out": ev["timed_out"],
                    "proxy": ev.get("proxy"),
                    "proxy_unreachable": bool(ev.get("proxy_unreachable")),
                    "attempt": ev.get("attempt") or result["attempt"],
                }
            )
        elif kind == "error":
            raise ValueError(ev.get("message") or "poc run failed")
    result["stdout"] = "".join(stdout_parts)
    result["stderr"] = "".join(stderr_parts)
    return result
