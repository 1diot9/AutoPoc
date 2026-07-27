from __future__ import annotations

import json
import threading
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

from .paths import (
    auto_live_events_path,
    auto_live_log_path,
    job_live_events_path,
    job_live_log_path,
    vuln_live_events_path,
    vuln_live_log_path,
)

_CST = timezone(timedelta(hours=8))
_CMD_OUTPUT_LIMIT = 800


def _ts() -> str:
    return datetime.now(_CST).strftime("%H:%M:%S")


class LiveLogService:
    def __init__(self) -> None:
        self._lock = threading.Lock()

    def _write_line(self, path: Path, line: str) -> None:
        with self._lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as f:
                f.write(line)

    def _write_event(self, path: Path, ev: dict[str, Any]) -> dict[str, Any]:
        payload = {"ts": _ts(), **ev}
        line = json.dumps(payload, ensure_ascii=False) + "\n"
        self._write_line(path, line)
        return payload

    def _read_from(self, path: Path, offset: int) -> tuple[str, int]:
        if not path.exists():
            return "", offset
        with self._lock:
            size = path.stat().st_size
            if offset > size:
                offset = 0
            with path.open("r", encoding="utf-8", errors="replace") as f:
                f.seek(offset)
                data = f.read()
                new_offset = f.tell()
        return data, new_offset

    def _read_events(self, path: Path, offset: int) -> tuple[list[dict[str, Any]], int]:
        data, new_offset = self._read_from(path, offset)
        events: list[dict[str, Any]] = []
        for line in data.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                events.append(obj)
        return events, new_offset

    def append(self, job_id: int, message: str, source: str = "system") -> None:
        text = message.rstrip()
        line = f"[{_ts()}] [{source}] {text}\n"
        self._write_line(job_live_log_path(job_id), line)
        self._write_event(
            job_live_events_path(job_id),
            {"kind": "system", "text": text, "source": source},
        )

    def append_event(self, job_id: int, ev: dict[str, Any]) -> None:
        self._write_event(job_live_events_path(job_id), ev)

    def read_from(self, job_id: int, offset: int) -> tuple[str, int]:
        return self._read_from(job_live_log_path(job_id), offset)

    def read_events_from(self, job_id: int, offset: int) -> tuple[list[dict[str, Any]], int]:
        return self._read_events(job_live_events_path(job_id), offset)

    def tail(self, job_id: int, max_bytes: int = 65536) -> str:
        return self._tail(job_live_log_path(job_id), max_bytes)

    def append_vuln(self, job_id: int, vuln_id: int, message: str, source: str = "system") -> None:
        text = message.rstrip()
        line = f"[{_ts()}] [{source}] {text}\n"
        self._write_line(vuln_live_log_path(job_id, vuln_id), line)
        self._write_event(
            vuln_live_events_path(job_id, vuln_id),
            {"kind": "system", "text": text, "source": source},
        )

    def append_vuln_event(self, job_id: int, vuln_id: int, ev: dict[str, Any]) -> None:
        self._write_event(vuln_live_events_path(job_id, vuln_id), ev)

    def read_vuln_from(self, job_id: int, vuln_id: int, offset: int) -> tuple[str, int]:
        return self._read_from(vuln_live_log_path(job_id, vuln_id), offset)

    def read_vuln_events_from(
        self, job_id: int, vuln_id: int, offset: int
    ) -> tuple[list[dict[str, Any]], int]:
        return self._read_events(vuln_live_events_path(job_id, vuln_id), offset)

    def tail_vuln(self, job_id: int, vuln_id: int, max_bytes: int = 65536) -> str:
        return self._tail(vuln_live_log_path(job_id, vuln_id), max_bytes)

    def append_auto(self, message: str, source: str = "system") -> None:
        """全局自动模式日志（跨任务）。"""
        text = message.rstrip()
        line = f"[{_ts()}] [{source}] {text}\n"
        self._write_line(auto_live_log_path(), line)
        self._write_event(
            auto_live_events_path(),
            {"kind": "system", "text": text, "source": source},
        )

    def read_auto_from(self, offset: int) -> tuple[str, int]:
        return self._read_from(auto_live_log_path(), offset)

    def read_auto_events_from(self, offset: int) -> tuple[list[dict[str, Any]], int]:
        return self._read_events(auto_live_events_path(), offset)

    def clear_auto_log(self) -> None:
        with self._lock:
            for path in (auto_live_log_path(), auto_live_events_path()):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("", encoding="utf-8")

    def find_latest_thread_id(
        self,
        job_id: int,
        vuln_id: int | None = None,
        *,
        phase_prefix: str | None = None,
    ) -> str | None:
        """从 live.events 中找最近一次 Codex thread_id（进程中断后可据此 resume）。

        vuln_id 为 None 时读 job 级 events（discover）；否则读 vuln 级 events（poc 等）。
        """
        path = (
            vuln_live_events_path(job_id, vuln_id)
            if vuln_id is not None
            else job_live_events_path(job_id)
        )
        if not path.exists():
            return None
        latest: str | None = None
        with self._lock:
            with path.open("r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(obj, dict):
                        continue
                    tid = obj.get("thread_id")
                    if not tid:
                        continue
                    label = str(obj.get("phase_label") or "")
                    if phase_prefix and not label.startswith(phase_prefix):
                        continue
                    latest = str(tid)
        return latest

    def _tail(self, path: Path, max_bytes: int = 65536) -> str:
        if not path.exists():
            return ""
        with self._lock:
            size = path.stat().st_size
            start = max(0, size - max_bytes)
            with path.open("r", encoding="utf-8", errors="replace") as f:
                f.seek(start)
                return f.read()


def simplify_codex_event(raw: dict[str, Any]) -> dict[str, Any] | None:
    """把 codex --json JSONL 事件压成前端 LogLine 结构。"""
    t = raw.get("type")
    if t == "thread.started":
        return {"kind": "meta", "thread_id": raw.get("thread_id", "")}
    if t == "turn.completed":
        usage = raw.get("usage") or {}
        return {
            "kind": "tokens",
            "input": usage.get("input_tokens", 0),
            "output": usage.get("output_tokens", 0),
            "total": (usage.get("input_tokens", 0) or 0) + (usage.get("output_tokens", 0) or 0),
        }
    if t in ("item.started", "item.completed"):
        item = raw.get("item") or {}
        it = item.get("type")
        seq = item.get("id", "")
        phase = "start" if t == "item.started" else "done"
        if it == "agent_message":
            text = item.get("text", "") or ""
            if phase == "start" and not text.strip():
                return None
            return {"kind": "agent", "text": text, "seq": seq}
        # reasoning 默认不落盘（体积大且前端默认过滤）
        if it == "reasoning":
            return None
        if it == "command_execution":
            # 只保留 done：start 与 done 命令文本重复，且 start 无 output
            if phase == "start":
                return None
            ev: dict[str, Any] = {
                "kind": "cmd",
                "command": item.get("command", "") or "",
                "exit_code": item.get("exit_code"),
                "seq": seq,
                "phase": phase,
            }
            out = item.get("aggregated_output", "") or ""
            if out:
                ev["output"] = out[:_CMD_OUTPUT_LIMIT]
            return ev
    if t == "error":
        return {"kind": "error", "text": str(raw.get("message") or raw)}
    return None


live_log = LiveLogService()
