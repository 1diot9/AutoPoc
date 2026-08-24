"""Per-run Codex MCP allowlist.

``codex exec -c`` overlays ``~/.codex/config.toml``. AutoPoc disables every
user ``mcp_servers`` entry that is not in the allowlist, then enables or
injects only the debug MCP this PoC runtime needs.

Server launch specs are resolved from, in order:
1. ``~/.codex/config.toml`` ``[mcp_servers.*]``
2. ``~/.cursor/mcp.json`` ``mcpServers``
"""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from .codex_llm_config import codex_home

DEBUG_MCP_BY_RUNTIME: dict[str, tuple[str, ...]] = {
    "java": ("Java-debug-mcp",),
    "nodejs": ("Node-debug-mcp",),
    "python": ("Python-debug-mcp",),
    "php": ("Php-debug-mcp",),
}

EXTRA_MCP_BY_RUNTIME: dict[str, tuple[str, ...]] = {
    "java": ("jndi-exp", "fastjson-toolkit-http"),
}

_RUNTIME_ALIASES = {
    "java": "java",
    "jvm": "java",
    "node": "nodejs",
    "nodejs": "nodejs",
    "javascript": "nodejs",
    "python": "python",
    "py": "python",
    "php": "php",
}

_PHASES_WITH_DEBUG = frozenset({"poc"})


def normalize_runtime(raw: str | None) -> str | None:
    """Map a lab runtime string to a debug-MCP key, or None if none applies.

    Unknown languages (go, ruby, rust, …) return None so PoC injects no debugger.
    """
    token = (raw or "").strip().lower()
    if not token:
        return None
    return _RUNTIME_ALIASES.get(token)


def persist_runtime(raw: str | None, *, max_len: int = 32) -> str | None:
    """Canonical slug stored on DockerEnv / env.json.

    Known debug-MCP aliases collapse to java/nodejs/python/php; other languages
    keep a short lowercase slug so later phases can skip the debugger.
    """
    if not isinstance(raw, str):
        return None
    token = raw.strip().lower()
    if not token:
        return None
    return _RUNTIME_ALIASES.get(token) or token[:max_len]


def mcp_allowlist_for(
    *,
    phase: str,
    runtime: str | None = None,
) -> tuple[str, ...]:
    """Return MCP server names to enable for this Codex launch."""
    phase_l = (phase or "").strip().lower().split(":", 1)[0]
    names: list[str] = []
    if phase_l in _PHASES_WITH_DEBUG:
        rt = normalize_runtime(runtime)
        if rt:
            names.extend(DEBUG_MCP_BY_RUNTIME.get(rt, ()))
            names.extend(EXTRA_MCP_BY_RUNTIME.get(rt, ()))
    # preserve order, drop dupes
    seen: set[str] = set()
    out: list[str] = []
    for name in names:
        if name and name not in seen:
            seen.add(name)
            out.append(name)
    return tuple(out)


def _toml_lit(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, float):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return json.dumps([str(x) if not isinstance(x, (str, int, float, bool)) else x for x in value], ensure_ascii=False)
    return json.dumps(str(value), ensure_ascii=False)


def _load_codex_mcp_servers(home: Path | None = None) -> dict[str, dict[str, Any]]:
    path = (home or codex_home()) / "config.toml"
    if not path.is_file():
        return {}
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return {}
    block = data.get("mcp_servers") if isinstance(data, dict) else None
    if not isinstance(block, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for name, spec in block.items():
        if isinstance(name, str) and name.strip() and isinstance(spec, dict):
            out[name.strip()] = spec
    return out


def _load_cursor_mcp_servers(path: Path | None = None) -> dict[str, dict[str, Any]]:
    mcp_path = path if path is not None else Path.home() / ".cursor" / "mcp.json"
    if not mcp_path.is_file():
        return {}
    try:
        data = json.loads(mcp_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    block = data.get("mcpServers") if isinstance(data, dict) else None
    if not isinstance(block, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for name, spec in block.items():
        if isinstance(name, str) and name.strip() and isinstance(spec, dict):
            out[name.strip()] = spec
    return out


def merge_mcp_catalog(
    *,
    user_servers: Mapping[str, dict[str, Any]] | None = None,
    cursor_servers: Mapping[str, dict[str, Any]] | None = None,
) -> dict[str, dict[str, Any]]:
    """Cursor first, then Codex home (wins on overlap)."""
    catalog: dict[str, dict[str, Any]] = {}
    for src in (cursor_servers or {}, user_servers or {}):
        for name, spec in src.items():
            if name and isinstance(spec, dict):
                catalog[name] = spec
    return catalog


def _inject_spec(name: str, spec: Mapping[str, Any]) -> list[str]:
    prefix = f"mcp_servers.{name}"
    out = [f"{prefix}.enabled=true"]
    typ = spec.get("type")
    if isinstance(typ, str) and typ.strip():
        out.append(f"{prefix}.type={_toml_lit(typ.strip())}")
    command = spec.get("command")
    if isinstance(command, str) and command.strip():
        out.append(f"{prefix}.command={_toml_lit(command.strip())}")
    args = spec.get("args")
    if isinstance(args, list):
        out.append(f"{prefix}.args={_toml_lit([str(a) for a in args])}")
    cwd = spec.get("cwd")
    if isinstance(cwd, str) and cwd.strip():
        out.append(f"{prefix}.cwd={_toml_lit(cwd.strip())}")
    url = spec.get("url")
    if isinstance(url, str) and url.strip():
        out.append(f"{prefix}.url={_toml_lit(url.strip())}")
    env = spec.get("env")
    if isinstance(env, dict):
        for key, val in env.items():
            if not isinstance(key, str) or not key.strip():
                continue
            out.append(f"{prefix}.env.{key.strip()}={_toml_lit(str(val))}")
    headers = spec.get("headers")
    if headers is None:
        headers = spec.get("http_headers")
    if isinstance(headers, dict):
        for key, val in headers.items():
            if not isinstance(key, str) or not key.strip():
                continue
            out.append(f"{prefix}.http_headers.{key.strip()}={_toml_lit(str(val))}")
    timeout = spec.get("startup_timeout_sec")
    if isinstance(timeout, (int, float)) and not isinstance(timeout, bool):
        out.append(f"{prefix}.startup_timeout_sec={_toml_lit(timeout)}")
    return out


def mcp_config_overrides(
    allowlist: Sequence[str] | None,
    *,
    user_servers: Mapping[str, dict[str, Any]] | None = None,
    catalog: Mapping[str, dict[str, Any]] | None = None,
) -> list[str]:
    """Build ``codex -c`` overlays: disable non-allowlist, enable/inject allowlist."""
    allow = [n.strip() for n in (allowlist or ()) if isinstance(n, str) and n.strip()]
    allow_set = set(allow)
    user = dict(user_servers) if user_servers is not None else _load_codex_mcp_servers()
    resolved = (
        dict(catalog)
        if catalog is not None
        else merge_mcp_catalog(user_servers=user, cursor_servers=_load_cursor_mcp_servers())
    )

    overrides: list[str] = []
    for name in user:
        if name not in allow_set:
            overrides.append(f"mcp_servers.{name}.enabled=false")
    for name in allow:
        spec = resolved.get(name)
        if name in user:
            overrides.append(f"mcp_servers.{name}.enabled=true")
        elif isinstance(spec, dict) and spec:
            overrides.extend(_inject_spec(name, spec))
    return overrides


def describe_mcp_allowlist(allowlist: Iterable[str] | None) -> str:
    names = [n for n in (allowlist or ()) if n]
    if not names:
        return "本次 Codex 未注入 MCP（已禁用 ~/.codex 中的其它 mcp_servers）"
    return "本次 Codex 注入 MCP：" + "、".join(names)
