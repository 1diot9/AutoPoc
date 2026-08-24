"""上游 Chat Completions 错误识别与重试策略。"""

from __future__ import annotations

import random
from typing import Any


def extract_error_message(payload: Any) -> str:
    """从上游 JSON / 文本中抽出可读错误信息。"""
    if payload is None:
        return ""
    if isinstance(payload, str):
        return payload.strip()
    if not isinstance(payload, dict):
        return str(payload)
    err = payload.get("error")
    if isinstance(err, dict):
        parts = [
            str(err.get("code") or "").strip(),
            str(err.get("type") or "").strip(),
            str(err.get("message") or "").strip(),
        ]
        return ": ".join(p for p in parts if p)
    if isinstance(err, str) and err.strip():
        return err.strip()
    msg = payload.get("message")
    if isinstance(msg, str) and msg.strip():
        return msg.strip()
    return ""


def chunk_has_error(chunk: dict[str, Any]) -> bool:
    """SSE chunk 是否为错误对象（无 choices / 仅 error）。"""
    if not isinstance(chunk, dict):
        return False
    if chunk.get("error") is not None:
        return True
    return False


def is_retryable_status(status_code: int) -> bool:
    return status_code in {408, 409, 425, 429, 500, 502, 503, 504}


def is_retryable_error_text(text: str) -> bool:
    t = (text or "").lower()
    if not t:
        return False
    needles = (
        "too many request",
        "rate_limit",
        "ratelimit",
        "rate limit",
        "throttl",
        "system capacity",
        "serviceunavailable",
        "service unavailable",
        "temporarily unavailable",
        "overloaded",
        "try again later",
        "server_error",
        "timeout",
        "timed out",
    )
    return any(n in t for n in needles)


def is_retryable_upstream(
    *,
    status_code: int | None = None,
    payload: Any = None,
    text: str = "",
) -> bool:
    if status_code is not None and is_retryable_status(status_code):
        return True
    blob = text or extract_error_message(payload)
    if isinstance(payload, dict):
        err = payload.get("error")
        if isinstance(err, dict):
            code = str(err.get("code") or "")
            etype = str(err.get("type") or "")
            if code.isdigit() and is_retryable_status(int(code)):
                return True
            if is_retryable_error_text(f"{code} {etype} {err.get('message') or ''}"):
                return True
    return is_retryable_error_text(blob)


def retry_delay_seconds(
    attempt: int,
    *,
    base: float = 2.0,
    maximum: float = 60.0,
) -> float:
    """attempt 从 0 起：指数退避 + 少量抖动。"""
    exp = max(0, int(attempt))
    delay = min(maximum, base * (2**exp))
    jitter = delay * 0.2 * random.random()
    return min(maximum, delay + jitter)
