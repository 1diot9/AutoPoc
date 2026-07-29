"""PoC 代理池：选择启用代理并生成子进程环境变量。"""

from __future__ import annotations

import threading
from urllib.parse import urlparse, urlunparse

from sqlalchemy.orm import Session

from ..models import AppSettings, PocProxy

ALLOWED_SCHEMES = frozenset({"http", "https", "socks5", "socks5h"})
DEFAULT_NO_PROXY = "localhost,127.0.0.1,::1"
# 代理不可达时的额外重试次数（不含首次）
MAX_PROXY_RETRIES = 3

_rr_lock = threading.Lock()
_rr_index = 0

# 判定「代理/链路不可达」的关键词（小写匹配）
_PROXY_UNREACHABLE_MARKERS = (
    "proxyerror",
    "proxy connection error",
    "proxyconnectionerror",
    "cannot connect to proxy",
    "unable to connect to proxy",
    "failed to connect to proxy",
    "connection to proxy",
    "tunnel connection failed",
    "sockshttpsconnectionpool",
    "sockshttpconnectionpool",
    "socks5 connection",
    "socks connection",
    "407 proxy",
    "proxy authentication required",
    "err_proxy",
    "proxy refused",
    "proxyconnect",
    "httpconnectionpool(host=",  # requests 连代理失败时常带
    "newconnectionerror",
    "failed to establish a new connection",
    "connection refused",
    "nodename nor servname",
    "name or service not known",
    "network is unreachable",
    "no route to host",
    "connection reset by peer",
    "remote end closed connection",
    "max retries exceeded",
    "connecttimeout",
    "connect time-out",
    "connect timeout",
)


def validate_proxy_url(url: str) -> str:
    """校验并规范化代理 URL；非法则抛 ValueError。"""
    raw = (url or "").strip()
    if not raw:
        raise ValueError("代理 URL 不能为空")
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ValueError(
            f"不支持的代理协议 {scheme or '(空)'}，允许: http / https / socks5 / socks5h"
        )
    if not parsed.hostname:
        raise ValueError("代理 URL 必须包含主机名")
    # 规范化 scheme 小写，保留认证与端口
    netloc = parsed.netloc
    normalized = urlunparse((scheme, netloc, "", "", "", ""))
    return normalized


def redact_proxy_url(url: str) -> str:
    """脱敏：仅返回 scheme://host:port，去掉用户名密码。"""
    try:
        parsed = urlparse(url)
    except Exception:  # noqa: BLE001
        return "(invalid)"
    host = parsed.hostname or ""
    port = f":{parsed.port}" if parsed.port else ""
    scheme = (parsed.scheme or "http").lower()
    return f"{scheme}://{host}{port}"


def pick_proxy(
    db: Session,
    exclude: set[str] | frozenset[str] | None = None,
) -> str | None:
    """若总开关开启且存在启用条目，轮询返回一条代理 URL；否则 None。

    exclude: 本轮已尝试过的 URL，优先选其它代理；若全部排除则回退到全量轮询。
    """
    global _rr_index
    rows = _enabled_proxy_rows(db)
    if not rows:
        return None
    excluded = exclude or set()
    candidates = [r for r in rows if r.url not in excluded]
    if not candidates:
        candidates = rows
    with _rr_lock:
        idx = _rr_index % len(candidates)
        _rr_index += 1
    return candidates[idx].url


def poc_proxy_active(db: Session) -> bool:
    """总开关开启且至少有一条启用代理。"""
    return bool(_enabled_proxy_rows(db))


def _enabled_proxy_rows(db: Session) -> list[PocProxy]:
    settings_row = db.query(AppSettings).first()
    if settings_row is None or not bool(getattr(settings_row, "poc_proxy_enabled", False)):
        return []
    return (
        db.query(PocProxy)
        .filter(PocProxy.enabled.is_(True))
        .order_by(PocProxy.id.asc())
        .all()
    )


def is_proxy_unreachable_failure(
    stdout: str,
    stderr: str,
    *,
    timed_out: bool,
    exit_code: int | None,
    used_proxy: bool,
) -> bool:
    """判断本次失败是否更像代理/出口网络不可达（可触发换代理重试）。"""
    if not used_proxy:
        return False
    if exit_code == 0 and not timed_out:
        return False
    if timed_out:
        return True
    blob = f"{stdout}\n{stderr}".lower()
    return any(marker in blob for marker in _PROXY_UNREACHABLE_MARKERS)


def proxy_unreachable_message(
    *,
    attempts: int,
    last_proxy_label: str | None,
) -> str:
    """最终失败时给用户看的明确错误文案。"""
    proxy_part = f"，最近使用 {last_proxy_label}" if last_proxy_label else ""
    return (
        f"[代理] 代理网络不可达：已尝试 {attempts} 次"
        f"（含最多 {MAX_PROXY_RETRIES} 次重试）{proxy_part}。"
        "请检查代理池可用性，或暂时关闭 PoC 代理。\n"
    )


def _merge_no_proxy(existing: str | None) -> str:
    parts: list[str] = []
    seen: set[str] = set()
    for raw in f"{existing or ''},{DEFAULT_NO_PROXY}".split(","):
        item = raw.strip()
        if not item:
            continue
        key = item.lower()
        if key in seen:
            continue
        seen.add(key)
        parts.append(item)
    return ",".join(parts)


def default_proxy_name(url: str) -> str:
    """由 URL 生成默认展示名（不含密码）。"""
    return redact_proxy_url(url)


def parse_proxy_line(line: str) -> tuple[str, str] | None:
    """解析单行代理配置。

    支持：
    - `http://user:pass@host:port`
    - `名称|url` / `名称\\turl`
    - `名称 url`（名称不含 ://）
    空行与 # 注释返回 None。
    """
    raw = (line or "").strip()
    if not raw or raw.startswith("#"):
        return None

    name: str | None = None
    url_part = raw

    if "|" in raw:
        left, right = raw.split("|", 1)
        if right.strip():
            name = left.strip() or None
            url_part = right.strip()
    elif "\t" in raw:
        left, right = raw.split("\t", 1)
        if right.strip():
            name = left.strip() or None
            url_part = right.strip()
    else:
        # `名称 http(s)|socks...://...`
        for scheme in ("http://", "https://", "socks5://", "socks5h://"):
            idx = raw.lower().find(scheme)
            if idx > 0:
                maybe_name = raw[:idx].strip()
                if maybe_name:
                    name = maybe_name
                    url_part = raw[idx:].strip()
                break

    url = validate_proxy_url(url_part)
    if not name:
        name = default_proxy_name(url)
    return name, url


def parse_proxy_lines(text: str) -> tuple[list[tuple[str, str]], list[tuple[int, str]]]:
    """解析多行文本。返回 (成功列表[(name,url)], 错误[(行号1起, 信息)])。"""
    ok: list[tuple[str, str]] = []
    errors: list[tuple[int, str]] = []
    for i, line in enumerate((text or "").splitlines(), start=1):
        try:
            parsed = parse_proxy_line(line)
        except ValueError as exc:
            errors.append((i, str(exc)))
            continue
        if parsed is None:
            continue
        ok.append(parsed)
    return ok, errors


def proxy_env_for(url: str, base_env: dict[str, str] | None = None) -> dict[str, str]:
    """根据代理 URL 生成 HTTP(S)/ALL_PROXY 环境变量；合并已有 NO_PROXY。"""
    base = base_env or {}
    no_proxy = _merge_no_proxy(base.get("NO_PROXY") or base.get("no_proxy"))
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    env: dict[str, str] = {
        "NO_PROXY": no_proxy,
        "no_proxy": no_proxy,
    }
    if scheme in ("socks5", "socks5h"):
        env["ALL_PROXY"] = url
        env["all_proxy"] = url
        # 部分库只认 HTTP_PROXY；对 SOCKS 也一并设置，便于 requests[socks] 等
        env["HTTP_PROXY"] = url
        env["HTTPS_PROXY"] = url
        env["http_proxy"] = url
        env["https_proxy"] = url
    else:
        env["HTTP_PROXY"] = url
        env["HTTPS_PROXY"] = url
        env["http_proxy"] = url
        env["https_proxy"] = url
    return env
