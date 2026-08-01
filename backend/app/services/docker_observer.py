"""Docker-phase Observer: file-level compose restart policy → interrupt + fix."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .compose_restart import (
    find_restart_violations,
    fix_compose_restart_policies,
    format_observer_correction,
)


@dataclass
class DockerObserverConfig:
    enabled: bool = True
    max_interrupts: int = 3
    cooldown_events: int = 4
    work_dir: Path | None = None


class DockerObserverRuntime:
    """Deterministic compose ``restart`` guard (no LLM). Compatible with codex pump."""

    def __init__(
        self,
        config: DockerObserverConfig,
        state: Any,
        on_event: Callable[[dict[str, Any]], None] | None = None,
        *,
        interrupts_remaining: int = 3,
    ) -> None:
        self.config = config
        self.state = state
        self.on_event = on_event
        self.interrupts_remaining = max(0, int(interrupts_remaining))
        self._lock = threading.Lock()
        self._event_count = 0
        self._cooldown_until = 0

    def _emit(self, text: str, *, kind: str = "system") -> None:
        if self.on_event:
            try:
                self.on_event({"kind": kind, "text": text})
            except Exception:  # noqa: BLE001
                pass

    def observe(self, raw: dict[str, Any]) -> None:
        if not self.config.enabled or self.interrupts_remaining <= 0:
            return
        if getattr(self.state, "abort_event", None) is not None and self.state.abort_event.is_set():
            return
        if raw.get("type") != "item.completed":
            return
        item = raw.get("item") or {}
        if not isinstance(item, dict):
            return
        itype = item.get("type")
        # file writes + compose up commands + turn boundaries
        if itype not in ("file_change", "command_execution", "agent_message"):
            return

        self._event_count += 1
        with self._lock:
            if self._event_count <= self._cooldown_until:
                return

        work = self.config.work_dir
        if work is None:
            return

        violations = find_restart_violations(work)
        if not violations:
            return

        fixed = fix_compose_restart_policies(work)
        reason = "compose restart policy forbidden"
        msg = format_observer_correction(
            work_dir=work, violations=violations, fixed=fixed
        )

        if getattr(self.state, "abort_event", None) is not None and self.state.abort_event.is_set():
            return
        if getattr(self.state, "proc_exited", False):
            return

        paths = ", ".join(sorted({str(v.path.name) for v in violations}))
        self._emit(
            f"Observer 文件纠偏：禁止的 compose restart（{paths}）"
            + (f"；已改写 {len(fixed)} 个文件" if fixed else ""),
        )
        self.state.observer_aborted = True
        self.state.observer_reason = reason
        self.state.observer_message = msg
        with self._lock:
            self._cooldown_until = self._event_count + max(
                0, int(self.config.cooldown_events)
            )
            self.interrupts_remaining = max(0, self.interrupts_remaining - 1)
        self.state.abort_event.set()
