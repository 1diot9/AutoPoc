"""Timeout 等无 turn.completed 时，从 Codex session rollout 回填 token。"""

from __future__ import annotations

import json
from pathlib import Path

from app.services.codex_runner import (
    _find_codex_rollout,
    _read_rollout_total_usage,
    _usage_delta,
)


def _write_rollout(path: Path, *, session_id: str, totals: list[tuple[int, int, int]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        json.dumps(
            {
                "timestamp": "2026-08-06T00:00:00.000Z",
                "type": "session_meta",
                "payload": {"session_id": session_id, "id": session_id},
            }
        )
    ]
    for tin, tout, cached in totals:
        lines.append(
            json.dumps(
                {
                    "timestamp": "2026-08-06T00:00:01.000Z",
                    "type": "event_msg",
                    "payload": {
                        "type": "token_count",
                        "info": {
                            "total_token_usage": {
                                "input_tokens": tin,
                                "cached_input_tokens": cached,
                                "output_tokens": tout,
                                "total_tokens": tin + tout,
                            },
                            "last_token_usage": {
                                "input_tokens": tin,
                                "cached_input_tokens": cached,
                                "output_tokens": tout,
                                "total_tokens": tin + tout,
                            },
                        },
                    },
                }
            )
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_find_and_read_rollout_total(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    sid = "019fd000-aaaa-bbbb-cccc-ddddeeeeffff"
    rollout = (
        tmp_path
        / "sessions"
        / "2026"
        / "08"
        / "06"
        / f"rollout-2026-08-06T12-00-00-{sid}.jsonl"
    )
    _write_rollout(
        rollout,
        session_id=sid,
        totals=[(100, 10, 20), (5000, 80, 1000)],
    )

    assert _find_codex_rollout(sid) == rollout
    assert _read_rollout_total_usage(sid) == (5000, 80, 1000)


def test_usage_delta_for_resume_and_timeout() -> None:
    assert _usage_delta((5000, 80, 1000), None) == (5000, 80, 1000)
    assert _usage_delta((5000, 80, 1000), (4000, 50, 800)) == (1000, 30, 200)
    assert _usage_delta((4000, 50, 800), (4000, 50, 800)) is None
    assert _usage_delta(None, (1, 2, 3)) is None


def test_timeout_recovery_prefers_rollout_delta(tmp_path: Path, monkeypatch) -> None:
    """模拟 timeout：stream 无 tokens，rollout 有用量 → 回填 delta。"""
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    sid = "019fd111-aaaa-bbbb-cccc-ddddeeeeffff"
    rollout = (
        tmp_path
        / "sessions"
        / "2026"
        / "08"
        / "06"
        / f"rollout-2026-08-06T13-00-00-{sid}.jsonl"
    )
    _write_rollout(rollout, session_id=sid, totals=[(12345, 678, 900)])

    baseline = None  # 新 session
    recovered = _usage_delta(_read_rollout_total_usage(sid), baseline)
    assert recovered == (12345, 678, 900)

    # resume 后再跑一轮并 timeout：只记增量
    _write_rollout(
        rollout,
        session_id=sid,
        totals=[(12345, 678, 900), (15000, 800, 1100)],
    )
    recovered2 = _usage_delta(_read_rollout_total_usage(sid), (12345, 678, 900))
    assert recovered2 == (2655, 122, 200)
