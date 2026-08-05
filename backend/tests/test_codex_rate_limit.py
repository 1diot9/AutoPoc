"""Codex 429 限流识别与休眠辅助。"""

from __future__ import annotations

import threading
import time

from app.services.codex_runner import (
    CodexResult,
    _interruptible_sleep,
    _is_codex_rate_limited,
    _looks_like_rate_limit,
)


def test_looks_like_rate_limit_variants() -> None:
    assert _looks_like_rate_limit("Error: 429 Too Many Requests")
    assert _looks_like_rate_limit('{"type":"rate_limit_exceeded"}')
    assert _looks_like_rate_limit("rate limit exceeded, please retry")
    assert not _looks_like_rate_limit("HTTP 200 OK")
    assert not _looks_like_rate_limit("port 429 is open")  # 无 too many / rate


def test_is_codex_rate_limited_requires_failure() -> None:
    ok = CodexResult(
        returncode=0,
        stdout="",
        stderr="429 Too Many Requests",
        session_id=None,
    )
    assert not _is_codex_rate_limited(ok)

    fail = CodexResult(
        returncode=1,
        stdout='{"type":"error","message":"429 Too Many Requests"}',
        stderr="",
        session_id="abc",
    )
    assert _is_codex_rate_limited(fail)

    cancelled = CodexResult(
        returncode=130,
        stdout="",
        stderr="429 Too Many Requests",
        session_id=None,
        cancelled=True,
    )
    assert not _is_codex_rate_limited(cancelled)


def test_interruptible_sleep_honors_cancel() -> None:
    ev = threading.Event()

    def _cancel() -> None:
        time.sleep(0.2)
        ev.set()

    threading.Thread(target=_cancel, daemon=True).start()
    started = time.time()
    slept = _interruptible_sleep(30.0, ev)
    elapsed = time.time() - started
    assert slept < 2.0
    assert elapsed < 2.0
