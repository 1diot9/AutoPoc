"""AppSettings 中的 LLM Provider / 角色解析。

角色：worker / reviewer / observer / tools_builder；
Discover、Docker、Enten 等沿用 worker。未配置时回退 AUTOPOC_CODEX_* / ~/.codex。
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any, Literal

from ..config import settings as env_settings
from ..models import AppSettings
from ..schemas import LlmProviderIn, LlmProviderOut, LlmRoleAssignment, SettingsOut
from .codex_llm_config import CodexLlmEndpoint, resolve_codex_llm_endpoint

LlmRole = Literal["worker", "reviewer", "observer", "tools_builder"]
LLM_ROLES: tuple[LlmRole, ...] = ("worker", "reviewer", "observer", "tools_builder")
_REASONING = frozenset({"", "minimal", "low", "medium", "high"})
_WIRE = frozenset({"responses", "chat"})


@dataclass(frozen=True)
class ResolvedLlm:
    base_url: str
    wire_api: str
    model: str
    env_key: str
    api_key: str
    reasoning_effort: str
    source: str


def _parse_json(raw: str | None, default: Any) -> Any:
    text = (raw or "").strip()
    if not text:
        return default
    try:
        return json.loads(text)
    except (TypeError, json.JSONDecodeError):
        return default


def load_providers_raw(row: AppSettings | None) -> list[dict[str, Any]]:
    data = _parse_json(getattr(row, "llm_providers", None) if row else None, [])
    if not isinstance(data, list):
        return []
    return [p for p in data if isinstance(p, dict)]


def load_roles_raw(row: AppSettings | None) -> dict[str, Any]:
    data = _parse_json(getattr(row, "llm_roles", None) if row else None, {})
    if not isinstance(data, dict):
        return {}
    return data


def providers_for_api(row: AppSettings | None) -> list[LlmProviderOut]:
    out: list[LlmProviderOut] = []
    for p in load_providers_raw(row):
        pid = str(p.get("id") or "").strip()
        if not pid:
            continue
        wire = str(p.get("wire_api") or "responses").strip().lower()
        if wire not in _WIRE:
            wire = "responses"
        out.append(
            LlmProviderOut(
                id=pid,
                name=str(p.get("name") or pid).strip() or pid,
                base_url=str(p.get("base_url") or "").strip(),
                wire_api=wire,
                env_key=str(p.get("env_key") or "OPENAI_API_KEY").strip() or "OPENAI_API_KEY",
                api_key_set=bool(str(p.get("api_key") or "").strip()),
            )
        )
    return out


def roles_for_api(row: AppSettings | None) -> dict[str, LlmRoleAssignment]:
    raw = load_roles_raw(row)
    out: dict[str, LlmRoleAssignment] = {}
    for role in LLM_ROLES:
        item = raw.get(role)
        if isinstance(item, dict):
            out[role] = LlmRoleAssignment(
                provider_id=str(item.get("provider_id") or "").strip(),
                model=str(item.get("model") or "").strip(),
                reasoning_effort=str(item.get("reasoning_effort") or "").strip(),
            )
        else:
            out[role] = LlmRoleAssignment()
    return out


def settings_out_from_row(row: AppSettings) -> SettingsOut:
    data: dict[str, Any] = {}
    for name in SettingsOut.model_fields:
        if name in ("llm_providers", "llm_roles"):
            continue
        if hasattr(row, name):
            data[name] = getattr(row, name)
    data["llm_providers"] = providers_for_api(row)
    data["llm_roles"] = roles_for_api(row)
    return SettingsOut.model_validate(data)


def merge_providers_update(
    existing_raw: list[dict[str, Any]],
    incoming: list[LlmProviderIn],
) -> list[dict[str, Any]]:
    """合并 Provider 更新：api_key 为 None 时保留原密钥。"""
    old_by_id = {
        str(p.get("id") or "").strip(): p
        for p in existing_raw
        if str(p.get("id") or "").strip()
    }
    merged: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in incoming:
        pid = (item.id or "").strip()
        if not pid:
            raise ValueError("Provider id 不能为空")
        if pid in seen:
            raise ValueError(f"重复的 Provider id: {pid}")
        seen.add(pid)
        name = (item.name or "").strip() or pid
        base_url = (item.base_url or "").strip()
        wire = (item.wire_api or "responses").strip().lower()
        if wire not in _WIRE:
            raise ValueError(f"Provider {pid}: wire_api 须为 responses 或 chat")
        env_key = (item.env_key or "").strip() or "OPENAI_API_KEY"
        prev = old_by_id.get(pid) or {}
        if item.api_key is None:
            api_key = str(prev.get("api_key") or "")
        else:
            api_key = item.api_key.strip()
        merged.append(
            {
                "id": pid,
                "name": name,
                "base_url": base_url,
                "wire_api": wire,
                "env_key": env_key,
                "api_key": api_key,
            }
        )
    return merged


def validate_and_dump_roles(
    roles: dict[str, LlmRoleAssignment],
    provider_ids: set[str],
) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for role in LLM_ROLES:
        assign = roles.get(role) or LlmRoleAssignment()
        pid = (assign.provider_id or "").strip()
        model = (assign.model or "").strip()
        effort = (assign.reasoning_effort or "").strip()
        if effort and effort not in _REASONING:
            raise ValueError(
                f"角色 {role}: reasoning_effort 须为空或 minimal/low/medium/high"
            )
        if pid and pid not in provider_ids:
            raise ValueError(f"角色 {role}: provider_id「{pid}」不存在")
        if pid and not model:
            raise ValueError(f"角色 {role}: 已选 Provider 时必须填写模型名")
        out[role] = {
            "provider_id": pid,
            "model": model,
            "reasoning_effort": effort,
        }
    # 允许传入额外 key 时忽略；只持久化已知角色
    return out


def _resolve_api_key(env_key: str, stored_key: str) -> str:
    if (stored_key or "").strip():
        return stored_key.strip()
    key_name = (env_key or "").strip() or "OPENAI_API_KEY"
    return (
        (os.environ.get(key_name) or "").strip()
        or (os.environ.get("OPENAI_API_KEY") or "").strip()
    )


def _from_env_fallback(
    *,
    model_override: str = "",
    reasoning_override: str = "",
) -> ResolvedLlm | None:
    """无 DB 绑定时：对齐 Codex CLI 的 env 配置；Observer 可再走 ~/.codex。"""
    base = (env_settings.codex_base_url or "").rstrip("/")
    wire = (env_settings.codex_wire_api or "responses").strip().lower()
    if wire not in _WIRE:
        wire = "responses"
    model = (model_override or env_settings.codex_model or "").strip()
    env_key = (env_settings.codex_env_key or "OPENAI_API_KEY").strip() or "OPENAI_API_KEY"
    api_key = _resolve_api_key(env_key, "")
    effort = (
        reasoning_override
        or (env_settings.codex_reasoning_effort or "")
    ).strip()
    if effort and effort not in _REASONING - {""}:
        effort = ""

    if base or model or api_key:
        return ResolvedLlm(
            base_url=base,
            wire_api=wire,
            model=model,
            env_key=env_key,
            api_key=api_key,
            reasoning_effort=effort,
            source="AUTOPOC_CODEX_*",
        )
    return None


def resolve_role_llm(
    row: AppSettings | None,
    role: LlmRole,
) -> ResolvedLlm | None:
    """按角色解析 LLM；无绑定则回退 env / ~/.codex。"""
    if role not in LLM_ROLES:
        role = "worker"

    providers = {str(p.get("id") or "").strip(): p for p in load_providers_raw(row)}
    roles = load_roles_raw(row)
    assign = roles.get(role) if isinstance(roles.get(role), dict) else None
    pid = str((assign or {}).get("provider_id") or "").strip()
    model = str((assign or {}).get("model") or "").strip()
    effort = str((assign or {}).get("reasoning_effort") or "").strip()
    if effort and effort not in _REASONING - {""}:
        effort = ""

    if pid and pid in providers:
        p = providers[pid]
        base = str(p.get("base_url") or "").rstrip("/")
        wire = str(p.get("wire_api") or "responses").strip().lower()
        if wire not in _WIRE:
            wire = "responses"
        env_key = str(p.get("env_key") or "OPENAI_API_KEY").strip() or "OPENAI_API_KEY"
        stored = str(p.get("api_key") or "")
        api_key = _resolve_api_key(env_key, stored)
        # 库内未存 key 时，再试 ~/.codex auth（与 Observer 历史行为对齐）
        if not api_key:
            ep = resolve_codex_llm_endpoint()
            if ep and ep.api_key:
                api_key = ep.api_key
        name = str(p.get("name") or pid)
        return ResolvedLlm(
            base_url=base,
            wire_api=wire,
            model=model,
            env_key=env_key,
            api_key=api_key,
            reasoning_effort=effort,
            source=f"settings:{role}:{name}",
        )

    # 无 Provider 绑定：env 优先；Observer 可完整走 ~/.codex 端点
    fallback = _from_env_fallback(model_override=model, reasoning_override=effort)
    if fallback is not None and (fallback.base_url or fallback.model or fallback.api_key):
        # 若仅有 env model 但无 base，仍返回供 CLI 用 --model
        if fallback.base_url or fallback.model:
            return fallback

    ep = resolve_codex_llm_endpoint()
    if ep is None:
        return fallback
    return ResolvedLlm(
        base_url=ep.base_url,
        wire_api=ep.wire_api,
        model=model or ep.model,
        env_key=env_settings.codex_env_key or "OPENAI_API_KEY",
        api_key=ep.api_key,
        reasoning_effort=effort or (env_settings.codex_reasoning_effort or "").strip(),
        source=ep.source,
    )


def resolve_role_llm_from_db(role: LlmRole) -> ResolvedLlm | None:
    """打开短会话读取 AppSettings 后按角色解析。"""
    from ..models import SessionLocal

    with SessionLocal() as db:
        row = db.query(AppSettings).first()
        return resolve_role_llm(row, role)


def prepare_llm_for_codex(resolved: ResolvedLlm | None) -> ResolvedLlm | None:
    """Codex CLI 仅支持 Responses：``wire_api=chat`` 时改写到本地透明代理。

    Observer / 连通性探测应继续直连上游 Chat，不要调用本函数。
    """
    if resolved is None:
        return None
    wire = (resolved.wire_api or "").strip().lower()
    if wire != "chat":
        return resolved
    base = (resolved.base_url or "").rstrip("/")
    if not base:
        return resolved

    from .wire_gateway.manager import wire_gateway_manager

    route = wire_gateway_manager.register(
        upstream_base=base,
        api_key=(resolved.api_key or "").strip(),
    )
    local = wire_gateway_manager.local_base_url(route.route_id)
    return ResolvedLlm(
        base_url=local,
        wire_api="responses",
        model=resolved.model,
        env_key=resolved.env_key,
        api_key=resolved.api_key,
        reasoning_effort=resolved.reasoning_effort,
        source=f"{resolved.source}+wire_gateway",
    )


def resolved_to_endpoint(resolved: ResolvedLlm) -> CodexLlmEndpoint:
    return CodexLlmEndpoint(
        base_url=resolved.base_url,
        wire_api=resolved.wire_api,
        model=resolved.model or "gpt-4o-mini",
        api_key=resolved.api_key,
        source=resolved.source,
    )


def dump_providers_json(providers: list[dict[str, Any]]) -> str:
    return json.dumps(providers, ensure_ascii=False)


def dump_roles_json(roles: dict[str, dict[str, str]]) -> str:
    return json.dumps(roles, ensure_ascii=False)


def resolve_provider_credentials(
    row: AppSettings | None,
    *,
    provider_id: str = "",
    base_url: str | None = None,
    env_key: str | None = None,
    api_key: str | None = None,
) -> tuple[str, str, str]:
    """解析用于拉取模型列表的 base_url / env_key / api_key。

    前端可传草稿字段；``api_key is None`` 且有 provider_id 时用库内密钥。
    """
    providers = {str(p.get("id") or "").strip(): p for p in load_providers_raw(row)}
    stored = providers.get((provider_id or "").strip()) if provider_id else None

    if base_url is not None:
        base = base_url.strip().rstrip("/")
    elif stored:
        base = str(stored.get("base_url") or "").strip().rstrip("/")
    else:
        base = ""

    if env_key is not None and env_key.strip():
        key_name = env_key.strip()
    elif stored:
        key_name = str(stored.get("env_key") or "OPENAI_API_KEY").strip() or "OPENAI_API_KEY"
    else:
        key_name = "OPENAI_API_KEY"

    if api_key is not None:
        # 显式传入（含 ""）：用传入值，再回退环境变量
        key = _resolve_api_key(key_name, api_key)
    elif stored:
        key = _resolve_api_key(key_name, str(stored.get("api_key") or ""))
    else:
        key = _resolve_api_key(key_name, "")

    if not key:
        ep = resolve_codex_llm_endpoint()
        if ep and ep.api_key:
            key = ep.api_key
    return base, key_name, key


def list_provider_models(
    row: AppSettings | None,
    *,
    provider_id: str = "",
    base_url: str | None = None,
    env_key: str | None = None,
    api_key: str | None = None,
) -> tuple[list[str], str]:
    """调用 OpenAI 兼容 ``GET /models``，返回排序后的 model id 列表与来源说明。"""
    import httpx

    from .codex_llm_config import models_url

    base, _key_name, key = resolve_provider_credentials(
        row,
        provider_id=provider_id,
        base_url=base_url,
        env_key=env_key,
        api_key=api_key,
    )
    if not base:
        raise ValueError("Provider 未配置 Base URL")
    url = models_url(base)
    headers: dict[str, str] = {"Accept": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    try:
        with httpx.Client(timeout=30.0) as client:
            resp = client.get(url, headers=headers)
    except httpx.HTTPError as exc:
        raise ValueError(f"请求模型列表失败: {exc}") from exc
    if resp.status_code >= 400:
        detail = (resp.text or "")[:300]
        raise ValueError(f"模型列表 HTTP {resp.status_code}: {detail or resp.reason_phrase}")
    try:
        payload = resp.json()
    except Exception as exc:  # noqa: BLE001
        raise ValueError("模型列表响应不是 JSON") from exc
    ids: list[str] = []
    data = payload.get("data") if isinstance(payload, dict) else None
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                mid = str(item.get("id") or "").strip()
                if mid:
                    ids.append(mid)
            elif isinstance(item, str) and item.strip():
                ids.append(item.strip())
    elif isinstance(payload, list):
        for item in payload:
            if isinstance(item, dict):
                mid = str(item.get("id") or "").strip()
                if mid:
                    ids.append(mid)
            elif isinstance(item, str) and item.strip():
                ids.append(item.strip())
    # 去重保序
    seen: set[str] = set()
    ordered: list[str] = []
    for mid in ids:
        if mid not in seen:
            seen.add(mid)
            ordered.append(mid)
    ordered.sort(key=str.lower)
    return ordered, url


def test_provider_connection(
    row: AppSettings | None,
    *,
    provider_id: str = "",
    base_url: str | None = None,
    env_key: str | None = None,
    api_key: str | None = None,
    wire_api: str | None = None,
    model: str | None = None,
    models: list[str] | None = None,
) -> dict[str, Any]:
    """连通性测试：先 GET /models；再对绑定模型逐一做极简 chat/responses 探测。"""
    import time

    import httpx

    from .codex_llm_config import chat_completions_url, models_url, responses_url

    started = time.perf_counter()
    base, _key_name, key = resolve_provider_credentials(
        row,
        provider_id=provider_id,
        base_url=base_url,
        env_key=env_key,
        api_key=api_key,
    )
    if not base:
        return {
            "ok": False,
            "latency_ms": 0,
            "message": "Provider 未配置 Base URL",
            "models_url": "",
            "model_count": None,
            "has_api_key": bool(key),
            "probe": "models",
            "probe_results": [],
        }

    url = models_url(base)
    headers: dict[str, str] = {"Accept": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"

    try:
        with httpx.Client(timeout=30.0) as client:
            resp = client.get(url, headers=headers)
    except httpx.HTTPError as exc:
        return {
            "ok": False,
            "latency_ms": int((time.perf_counter() - started) * 1000),
            "message": f"无法连接: {exc}",
            "models_url": url,
            "model_count": None,
            "has_api_key": bool(key),
            "probe": "models",
            "probe_results": [],
        }

    if resp.status_code >= 400:
        detail = (resp.text or "")[:200]
        return {
            "ok": False,
            "latency_ms": int((time.perf_counter() - started) * 1000),
            "message": f"/models HTTP {resp.status_code}: {detail or resp.reason_phrase}",
            "models_url": url,
            "model_count": None,
            "has_api_key": bool(key),
            "probe": "models",
            "probe_results": [],
        }

    model_count: int | None = None
    try:
        payload = resp.json()
        data = payload.get("data") if isinstance(payload, dict) else payload
        if isinstance(data, list):
            model_count = len(data)
    except Exception:  # noqa: BLE001
        model_count = None

    wire = (wire_api or "responses").strip().lower()
    if wire not in _WIRE:
        providers = {str(p.get("id") or "").strip(): p for p in load_providers_raw(row)}
        stored = providers.get((provider_id or "").strip()) if provider_id else None
        if stored:
            wire = str(stored.get("wire_api") or "responses").strip().lower()
        if wire not in _WIRE:
            wire = "responses"

    probe_models: list[str] = []
    seen_m: set[str] = set()
    for mid in list(models or []) + ([model] if model else []):
        name = (mid or "").strip()
        if name and name not in seen_m:
            seen_m.add(name)
            probe_models.append(name)

    if not probe_models:
        return {
            "ok": True,
            "latency_ms": int((time.perf_counter() - started) * 1000),
            "message": (
                f"连通成功（/models）"
                + (f"，列出 {model_count} 个模型" if model_count is not None else "")
                + ("；未检测到 API Key，若网关要求鉴权请配置" if not key else "")
                + "；无角色绑定模型，跳过推理探测"
            ),
            "models_url": url,
            "model_count": model_count,
            "has_api_key": bool(key),
            "probe": "models",
            "probe_results": [],
        }

    post_headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if key:
        post_headers["Authorization"] = f"Bearer {key}"
    probe_name = "chat" if wire == "chat" else "responses"
    probe_url = chat_completions_url(base) if wire == "chat" else responses_url(base)

    probe_results: list[dict[str, Any]] = []
    with httpx.Client(timeout=45.0) as client:
        for probe_model in probe_models:
            if wire == "chat":
                body: dict[str, Any] = {
                    "model": probe_model,
                    "temperature": 0,
                    "max_tokens": 1,
                    "messages": [{"role": "user", "content": "ping"}],
                }
            else:
                body = {
                    "model": probe_model,
                    "input": "ping",
                    "max_output_tokens": 16,
                }
            try:
                probe_resp = client.post(probe_url, headers=post_headers, json=body)
            except httpx.HTTPError as exc:
                probe_results.append(
                    {
                        "model": probe_model,
                        "ok": False,
                        "message": str(exc),
                        "probe": probe_name,
                    }
                )
                continue
            if probe_resp.status_code >= 400:
                detail = (probe_resp.text or "")[:200]
                probe_results.append(
                    {
                        "model": probe_model,
                        "ok": False,
                        "message": (
                            f"HTTP {probe_resp.status_code}: "
                            f"{detail or probe_resp.reason_phrase}"
                        ),
                        "probe": probe_name,
                    }
                )
                continue
            probe_results.append(
                {
                    "model": probe_model,
                    "ok": True,
                    "message": "ok",
                    "probe": probe_name,
                }
            )

    ok_models = [r["model"] for r in probe_results if r.get("ok")]
    fail_models = [r for r in probe_results if not r.get("ok")]
    all_ok = len(fail_models) == 0
    parts = [
        f"连通{'成功' if all_ok else '部分失败'}（/models + {probe_name}×{len(probe_models)}）",
    ]
    if model_count is not None:
        parts.append(f"列出 {model_count} 个模型")
    if ok_models:
        parts.append(f"通过: {', '.join(ok_models)}")
    if fail_models:
        fails = "; ".join(f"{r['model']}({r['message']})" for r in fail_models)
        parts.append(f"失败: {fails}")

    return {
        "ok": all_ok,
        "latency_ms": int((time.perf_counter() - started) * 1000),
        "message": "；".join(parts),
        "models_url": url,
        "model_count": model_count,
        "has_api_key": bool(key),
        "probe": probe_name if len(probe_models) == 1 else "mixed",
        "probe_results": probe_results,
    }
