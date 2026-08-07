"""Detect Codex commentary loops from --json JSONL events."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

# Codex agent_message 里重复的收尾标记（拆开写，避免被编辑器/工具链吞掉）
_THINK_CLOSE = "</" + "think>"
_WS_RE = re.compile(r"\s+")


def _normalize_segment(text: str, *, width: int = 100) -> str:
    s = _WS_RE.sub(" ", (text or "").strip()).lower()
    return s[:width]


@dataclass
class CommentaryLoopWatchdog:
    """观察 item.completed；确认 commentary 死循环时返回 abort reason。

    高置信触发（默认启用）：
    - 单条 agent_message / reasoning 中收尾标记过多
    - 单条消息内近重复片段过多（按收尾标记切分）
    - 连续多条近重复 agent_message（且带收尾标记，避免正常探索误杀）

    可选：``max_stale_agent_messages > 0`` 时，连续多条 agent_message
    中间没有 file_change 也会触发（探索型任务易误报，默认关闭）。
    """

    max_think_tags_per_message: int = 20
    max_repeated_segments: int = 6
    max_stale_agent_messages: int = 0  # 0 = disabled
    max_near_duplicate_messages: int = 3
    fingerprint_width: int = 100

    stale_agent_messages: int = 0
    recent_fingerprints: list[str] = field(default_factory=list)
    reason: str | None = None

    def observe(self, raw: dict) -> str | None:
        if self.reason:
            return self.reason
        if raw.get("type") != "item.completed":
            return None
        item = raw.get("item") or {}
        if not isinstance(item, dict):
            return None
        itype = item.get("type")

        if itype == "file_change":
            self.stale_agent_messages = 0
            self.recent_fingerprints.clear()
            return None

        if itype not in ("agent_message", "reasoning"):
            return None

        text = item.get("text") or ""
        reason = self._check_text(text, itype)
        if reason:
            self.reason = reason
            return reason

        if itype != "agent_message":
            return None

        think_count = text.count(_THINK_CLOSE)
        # 近重复只统计已开始「空转解说」的消息，避免正常探索短句误杀
        if think_count >= 1:
            fp = _normalize_segment(
                text.split(_THINK_CLOSE)[0], width=self.fingerprint_width
            )
            if fp:
                self.recent_fingerprints.append(fp)
                window = self.max_near_duplicate_messages
                if window > 0 and len(self.recent_fingerprints) >= window:
                    recent = self.recent_fingerprints[-window:]
                    if len(set(recent)) == 1:
                        self.reason = (
                            f"commentary loop: {window} near-duplicate agent_messages"
                        )
                        return self.reason

        if self.max_stale_agent_messages > 0:
            self.stale_agent_messages += 1
            if self.stale_agent_messages >= self.max_stale_agent_messages:
                self.reason = (
                    f"commentary loop: {self.stale_agent_messages} "
                    "agent_messages without file_change"
                )
                return self.reason
        return None

    def _check_text(self, text: str, itype: str) -> str | None:
        think_count = text.count(_THINK_CLOSE)
        if think_count >= self.max_think_tags_per_message:
            return (
                f"commentary loop: {think_count} think-close tags in one {itype}"
            )

        segments = [
            _normalize_segment(part, width=self.fingerprint_width)
            for part in text.split(_THINK_CLOSE)
            if part.strip()
        ]
        if len(segments) >= self.max_repeated_segments:
            top_n = Counter(segments).most_common(1)[0][1]
            if top_n >= self.max_repeated_segments:
                return (
                    f"commentary loop: segment repeated {top_n} times in one {itype}"
                )
        return None
