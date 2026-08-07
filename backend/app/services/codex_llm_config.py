"""Resolve OpenAI-compatible LLM endpoint for non-CLI callers (e.g. PoC Observer).

Codex CLI reads ``~/.codex/config.toml``; AutoPoc Observer historically only
looked at ``AUTOPOC_CODEX_*`` / process env, so with an empty AutoPoc base URL
it silently skipped the real LLM call. Mirror Codex home config here.
"""

from __future__ import annotations

import json
import os
import tomllib
from dataclasses import dataclass
from pathlib import Path

from ..config import settings


@dataclass(frozen=True)
class CodexLlmEndpoint:
    base_url: str
    wire_api: str  # responses | chat
    model: str
    api_key: str
    source: str  # human-readable where config came from


def codex_home() -> Path:
    raw = (os.environ.get("CODEX_HOME") or "").strip()
    if raw:
        return Path(raw).expanduser()
    return Path.home() / ".codex"


def _load_codex_toml(home: Path | None = None) -> dict:
    path = (home or codex_home()) / "config.toml"
    if not path.is_file():
        return {}
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _provider_block(cfg: dict) -> tuple[str, dict]:
    providers = cfg.get("model_providers")
    if not isinstance(providers, dict) or not providers:
        return "", {}
    name = str(cfg.get("model_provider") or "").strip()
    if name and isinstance(providers.get(name), dict):
        return name, providers[name]
    # Fall back to first provider table
    for key, val in providers.items():
        if isinstance(val, dict):
            return str(key), val
    return "", {}


def _api_key_from_auth_json(home: Path | None = None) -> str:
    path = (home or codex_home()) / "auth.json"
    if not path.is_file():
        return ""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ""
    if not isinstance(data, dict):
        return ""
    for key in ("OPENAI_API_KEY", "api_key", "access_token"):
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def resolve_codex_llm_endpoint() -> CodexLlmEndpoint | None:
    """Resolve base URL / wire / model / key for a one-shot HTTP LLM call.

    Priority:
    - base_url / wire / model: ``AUTOPOC_CODEX_*`` then ``~/.codex/config.toml``
    - api_key: env (``AUTOPOC_CODEX_ENV_KEY`` / ``OPENAI_API_KEY``), then
      provider ``experimental_bearer_token``, then ``~/.codex/auth.json``
    """
    home = codex_home()
    cfg = _load_codex_toml(home)
    provider_name, provider = _provider_block(cfg)

    settings_base = (settings.codex_base_url or "").rstrip("/")
    provider_base = str(provider.get("base_url") or "").rstrip("/")
    base = settings_base or provider_base

    settings_wire = (settings.codex_wire_api or "").strip().lower()
    provider_wire = str(provider.get("wire_api") or "").strip().lower()
    # Prefer explicit AutoPoc setting when non-empty; else provider; default responses.
    # Do NOT infer chat solely from ``/v1`` suffix — many responses proxies use /v1.
    wire = settings_wire or provider_wire or "responses"
    if wire not in ("responses", "chat"):
        wire = "responses"
    if "/chat" in base and wire != "responses":
        wire = "chat"

    model = (settings.codex_model or "").strip() or str(cfg.get("model") or "").strip()
    if not model:
        model = "gpt-4o-mini"

    env_key = settings.codex_env_key or "OPENAI_API_KEY"
    api_key = (
        (os.environ.get(env_key) or "").strip()
        or (os.environ.get("OPENAI_API_KEY") or "").strip()
        or str(provider.get("experimental_bearer_token") or "").strip()
        or _api_key_from_auth_json(home)
    )

    if not base and not api_key:
        return None

    if settings_base:
        source = "AUTOPOC_CODEX_BASE_URL"
    elif provider_base:
        source = f"~/.codex model_providers.{provider_name or 'custom'}"
    else:
        source = "OpenAI default + API key"

    return CodexLlmEndpoint(
        base_url=base,
        wire_api=wire,
        model=model,
        api_key=api_key,
        source=source,
    )


def chat_completions_url(base_url: str) -> str:
    base = (base_url or "").rstrip("/")
    if not base:
        return "https://api.openai.com/v1/chat/completions"
    if base.endswith("/chat/completions"):
        return base
    return f"{base}/chat/completions"


def responses_url(base_url: str) -> str:
    base = (base_url or "").rstrip("/")
    if not base:
        return "https://api.openai.com/v1/responses"
    if base.endswith("/responses"):
        return base
    return f"{base}/responses"


def models_url(base_url: str) -> str:
    """OpenAI-compatible ``GET …/models`` URL from a chat/responses base."""
    base = (base_url or "").rstrip("/")
    if not base:
        return "https://api.openai.com/v1/models"
    if base.endswith("/models"):
        return base
    for suffix in ("/chat/completions", "/completions", "/responses"):
        if base.endswith(suffix):
            base = base[: -len(suffix)].rstrip("/")
            break
    return f"{base}/models"
