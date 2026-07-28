from __future__ import annotations

from ...models import PhaseRun
from ..live_log import live_log


class SessionMixin:
    def find_discover_session(
        self,
        *,
        job_id: int,
        phase_runs: list[PhaseRun] | None = None,
    ) -> str | None:
        """查找可接续的 discover Codex session：优先 phase_runs，其次 live.events。"""
        runs = [
            r
            for r in (phase_runs or [])
            if r.phase == "discover" and r.codex_session
        ]
        if runs:
            runs.sort(key=lambda r: r.id, reverse=True)
            return runs[0].codex_session
        return live_log.find_latest_thread_id(job_id, phase_prefix="discover")

    def find_poc_session(
        self,
        *,
        job_id: int,
        vuln_id: int,
        phase_runs: list[PhaseRun] | None = None,
    ) -> str | None:
        """查找可接续的 POC Codex session：优先 phase_runs，其次 live.events。"""
        runs = [
            r
            for r in (phase_runs or [])
            if r.phase == "poc" and r.codex_session
        ]
        if runs:
            runs.sort(key=lambda r: r.id, reverse=True)
            return runs[0].codex_session
        return live_log.find_latest_thread_id(job_id, vuln_id, phase_prefix="poc:")

    def find_docker_session(
        self,
        *,
        job_id: int,
        vuln_id: int,
        phase_runs: list[PhaseRun] | None = None,
    ) -> str | None:
        """查找可接续的 Docker Codex session：优先 phase_runs，其次 live.events。"""
        runs = [
            r
            for r in (phase_runs or [])
            if r.phase == "docker" and r.codex_session
        ]
        if runs:
            runs.sort(key=lambda r: r.id, reverse=True)
            return runs[0].codex_session
        return live_log.find_latest_thread_id(job_id, vuln_id, phase_prefix="docker:")
