from __future__ import annotations

import json
import logging
import sys
import threading
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

from .paths import (
    auto_live_events_path,
    auto_live_log_path,
    benchmark_run_live_events_path,
    benchmark_run_live_log_path,
    job_live_events_path,
    job_live_log_path,
    vuln_live_events_path,
    vuln_live_log_path,
)

_CST = timezone(timedelta(hours=8))
_CMD_OUTPUT_LIMIT = 800


def _ts() -> str:
    return datetime.now(_CST).strftime("%H:%M:%S")


def _level_to_int(level: str) -> int:
    """把 DEBUG/INFO/WARNING/ERROR 等级名字转成 logging 级别数值。"""
    try:
        return int(getattr(logging, level.upper()))
    except (AttributeError, ValueError, TypeError):
        return logging.INFO


class _RawMessageFormatter(logging.Formatter):
    """只输出日志消息本身；结构化 JSON 由调用方构造。"""

    def format(self, record: logging.LogRecord) -> str:
        return record.getMessage()


def _setup_live_logger() -> logging.Logger:
    """初始化一条独立的结构化 logger，输出到 stderr，避免与 uvicorn 日志互相污染。"""
    logger = logging.getLogger("autopoc.live_log")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(_RawMessageFormatter())
        logger.addHandler(handler)
    return logger


class LiveLogService:
    def __init__(self) -> None:
        self._lock = threading.Lock()

    def _write_line(self, path: Path, line: str) -> None:
        with self._lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as f:
                f.write(line)

    def _write_event(
        self,
        path: Path,
        ev: dict[str, Any],
        level: str = "INFO",
        job_id: int | None = None,
        vuln_id: int | None = None,
    ) -> dict[str, Any]:
        payload = {"ts": _ts(), "level": level, **ev}
        if job_id is not None:
            payload.setdefault("job_id", job_id)
        if vuln_id is not None:
            payload.setdefault("vuln_id", vuln_id)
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

    def append(
        self, job_id: int, message: str, source: str = "system", level: str = "INFO"
    ) -> None:
        text = message.rstrip()
        line = f"[{_ts()}] [{source}] {text}\n"
        self._write_line(job_live_log_path(job_id), line)
        self._write_event(
            job_live_events_path(job_id),
            {"kind": "system", "text": text, "source": source},
            level=level,
            job_id=job_id,
        )
        self._structured_log(level, source, text, job_id=job_id)

    def append_event(
        self, job_id: int, ev: dict[str, Any], level: str = "INFO"
    ) -> None:
        self._write_event(job_live_events_path(job_id), ev, level=level, job_id=job_id)
        self._structured_log_event(level, ev, job_id=job_id)

    def read_from(self, job_id: int, offset: int) -> tuple[str, int]:
        return self._read_from(job_live_log_path(job_id), offset)

    def read_events_from(
        self, job_id: int, offset: int
    ) -> tuple[list[dict[str, Any]], int]:
        return self._read_events(job_live_events_path(job_id), offset)

    def tail(self, job_id: int, max_bytes: int = 65536) -> str:
        return self._tail(job_live_log_path(job_id), max_bytes)

    def append_vuln(
        self,
        job_id: int,
        vuln_id: int,
        message: str,
        source: str = "system",
        level: str = "INFO",
    ) -> None:
        text = message.rstrip()
        line = f"[{_ts()}] [{source}] {text}\n"
        self._write_line(vuln_live_log_path(job_id, vuln_id), line)
        self._write_event(
            vuln_live_events_path(job_id, vuln_id),
            {"kind": "system", "text": text, "source": source},
            level=level,
            job_id=job_id,
            vuln_id=vuln_id,
        )
        self._structured_log(level, source, text, job_id=job_id, vuln_id=vuln_id)

    def append_vuln_event(
        self,
        job_id: int,
        vuln_id: int,
        ev: dict[str, Any],
        level: str | None = None,
    ) -> None:
        if level is None:
            level = "ERROR" if ev.get("kind") == "error" else "INFO"
        self._write_event(
            vuln_live_events_path(job_id, vuln_id),
            ev,
            level=level,
            job_id=job_id,
            vuln_id=vuln_id,
        )
        self._structured_log_event(level, ev, job_id=job_id, vuln_id=vuln_id)

    def read_vuln_from(self, job_id: int, vuln_id: int, offset: int) -> tuple[str, int]:
        return self._read_from(vuln_live_log_path(job_id, vuln_id), offset)

    def read_vuln_events_from(
        self, job_id: int, vuln_id: int, offset: int
    ) -> tuple[list[dict[str, Any]], int]:
        return self._read_events(vuln_live_events_path(job_id, vuln_id), offset)

    def tail_vuln(self, job_id: int, vuln_id: int, max_bytes: int = 65536) -> str:
        return self._tail(vuln_live_log_path(job_id, vuln_id), max_bytes)

    def append_auto(
        self, message: str, source: str = "system", level: str = "INFO"
    ) -> None:
        """全局自动模式日志（跨任务）。"""
        text = message.rstrip()
        line = f"[{_ts()}] [{source}] {text}\n"
        self._write_line(auto_live_log_path(), line)
        self._write_event(
            auto_live_events_path(),
            {"kind": "system", "text": text, "source": source},
            level=level,
        )
        self._structured_log(level, source, text)

    def append_benchmark(
        self,
        run_id: str,
        message: str,
        source: str = "benchmark",
        level: str = "INFO",
    ) -> None:
        """Benchmark 跑分日志（按 run 隔离）。"""
        text = message.rstrip()
        line = f"[{_ts()}] [{source}] {text}\n"
        self._write_line(benchmark_run_live_log_path(run_id), line)
        self._write_event(
            benchmark_run_live_events_path(run_id),
            {"kind": "system", "text": text, "source": source, "run_id": run_id},
            level=level,
        )
        self._structured_log(level, source, text, extra={"run_id": run_id})

    def read_benchmark_from(self, run_id: str, offset: int) -> tuple[str, int]:
        return self._read_from(benchmark_run_live_log_path(run_id), offset)

    def read_benchmark_events_from(
        self, run_id: str, offset: int
    ) -> tuple[list[dict[str, Any]], int]:
        return self._read_events(benchmark_run_live_events_path(run_id), offset)

    def _structured_log(
        self,
        level: str,
        source: str,
        message: str,
        job_id: int | None = None,
        vuln_id: int | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        """通过 Python logging 输出一条结构化日志，包含 level 与相关性字段。"""
        payload: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": level,
            "source": source,
            "message": message,
        }
        if job_id is not None:
            payload["job_id"] = job_id
        if vuln_id is not None:
            payload["vuln_id"] = vuln_id
        if extra:
            payload.update(extra)
        try:
            _logger.log(_level_to_int(level), json.dumps(payload, ensure_ascii=False))
        except Exception:
            # 结构化日志不应阻塞主事件流
            pass

    def _structured_log_event(
        self,
        level: str,
        ev: dict[str, Any],
        job_id: int | None = None,
        vuln_id: int | None = None,
    ) -> None:
        """把事件字典转成结构化日志，避免在 stderr 输出里混入大段 command output。"""
        message = ev.get("text") or ev.get("command") or ev.get("kind") or ""
        extra = {
            k: v
            for k, v in ev.items()
            if k not in ("text", "source") and v is not None
        }
        self._structured_log(
            level,
            ev.get("source", "pipeline"),
            message,
            job_id=job_id,
            vuln_id=vuln_id,
            extra=extra,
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
        只扫描文件尾部，避免大 JSONL 全量读取阻塞列表/轮询。
        """
        path = (
            vuln_live_events_path(job_id, vuln_id)
            if vuln_id is not None
            else job_live_events_path(job_id)
        )
        if not path.exists():
            return None
        # thread_id 出现在近期事件中；尾部窗口足够 resume，且避免扫整份 百 KB~MB 日志
        text = self._tail(path, max_bytes=262144)
        if not text:
            return None
        latest: str | None = None
        for line in text.splitlines():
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
            if phase_prefix and not self._phase_label_matches(label, phase_prefix):
                continue
            latest = str(tid)
        return latest

    @staticmethod
    def _phase_label_matches(label: str, phase_prefix: str) -> bool:
        """匹配 phase_label。

        - 前缀以 ``:`` 结尾（如 ``poc:``）：按 startswith 匹配子阶段。
        - 否则要求恰好等于前缀，或以 ``{prefix}:`` 开头（如 ``discover`` /
          ``discover:conclude``），避免误匹配 ``discover-ghsa``。
        """
        if not phase_prefix:
            return True
        if phase_prefix.endswith(":"):
            return label.startswith(phase_prefix)
        return label == phase_prefix or label.startswith(f"{phase_prefix}:")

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
        tin = int(usage.get("input_tokens") or 0)
        tout = int(usage.get("output_tokens") or 0)
        # cached_input_tokens ⊆ input_tokens（缓存命中，非额外叠加）
        cached = int(usage.get("cached_input_tokens") or 0)
        return {
            "kind": "tokens",
            "input": tin,
            "output": tout,
            "cached": cached,
            "total": tin + tout,
        }
    if t in ("item.started", "item.completed"):
        item = raw.get("item") or {}
        it = item.get("type")
        seq = item.get("id", "")
        phase = "start" if t == "item.started" else "done"
        if it == "agent_message":
            text = item.get("text", "") or ""
            # started / completed 都可能带空 text（尤其 resume/chat 轮次），不落盘避免前端空白行
            if not text.strip():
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


_logger = _setup_live_logger()
live_log = LiveLogService()
