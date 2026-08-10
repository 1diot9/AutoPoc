from __future__ import annotations

import threading

from sqlalchemy.orm import Session

from ...models import AppSettings, SessionLocal
from .auto import AutoMixin
from .closed import ClosedSourceMixin
from .discover import DiscoverMixin
from .docker import DockerMixin
from .extra_artifacts import ExtraArtifactsMixin
from .phase_run import PhaseRunMixin
from .poc import PocMixin
from .review import ReviewMixin
from .sessions import SessionMixin
from .tools_builder import ToolsBuilderMixin
from .util import utcnow


class PipelineManager(
    SessionMixin,
    PhaseRunMixin,
    DiscoverMixin,
    DockerMixin,
    PocMixin,
    ReviewMixin,
    ExtraArtifactsMixin,
    ToolsBuilderMixin,
    AutoMixin,
    ClosedSourceMixin,
):
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._threads: dict[str, threading.Thread] = {}
        self._sem: threading.Semaphore | None = None
        self._auto_stop = threading.Event()
        self._auto_severities: list[str] = ["critical", "high", "medium"]
        self._auto_produce_enten: bool = False
        self._auto_custom_names: list[str] = []

    def _get_limits(self, db: Session) -> AppSettings:
        row = db.query(AppSettings).first()
        assert row is not None
        return row

    def _semaphore(self, db: Session) -> threading.Semaphore:
        limits = self._get_limits(db)
        with self._lock:
            if self._sem is None:
                self._sem = threading.Semaphore(max(1, limits.max_concurrent_vuln_phases))
            return self._sem

    def refresh_semaphore(self, max_concurrent: int) -> None:
        with self._lock:
            self._sem = threading.Semaphore(max(1, max_concurrent))

    def start_job(self, job_id: int) -> None:
        key = f"job:{job_id}"
        t = threading.Thread(target=self._run_discover_only, args=(job_id,), daemon=True, name=key)
        with self._lock:
            self._threads[key] = t
        t.start()

    def rerun_job_discover(
        self,
        job_id: int,
        *,
        resume: bool | None = None,
        instruction: str | None = None,
    ) -> None:
        key = f"job-discover:{job_id}:{utcnow().timestamp()}"
        t = threading.Thread(
            target=self._run_discover_only,
            args=(job_id, resume, instruction),
            daemon=True,
            name=key,
        )
        with self._lock:
            self._threads[key] = t
        t.start()

    def start_auto_pipeline(
        self,
        severities: list[str] | None = None,
        *,
        produce_enten: bool = False,
        custom_names: list[str] | None = None,
    ) -> bool:
        """对全局漏洞列表启动自动 docker/poc / 可选补产出。若已在跑则返回 False。"""
        key = "global-auto"
        with self._lock:
            existing = self._threads.get(key)
            if existing is not None and existing.is_alive():
                return False
            if severities is not None:
                self._auto_severities = list(severities)
            self._auto_produce_enten = bool(produce_enten)
            self._auto_custom_names = list(custom_names or [])
            self._auto_stop.clear()
            t = threading.Thread(
                target=self._run_auto_pipeline,
                daemon=True,
                name=key,
            )
            self._threads[key] = t
        t.start()
        return True

    def is_auto_running(self) -> bool:
        key = "global-auto"
        with self._lock:
            t = self._threads.get(key)
            return t is not None and t.is_alive()

    def is_auto_stopping(self) -> bool:
        return self.is_auto_running() and self._auto_stop.is_set()

    def rerun_vuln_phase(
        self,
        vuln_id: int,
        phase: str,
        *,
        resume: bool | None = None,
        instruction: str | None = None,
        custom_name: str | None = None,
    ) -> None:
        key = f"vuln:{vuln_id}:{phase}:{utcnow().timestamp()}"
        t = threading.Thread(
            target=self._run_vuln_phase,
            args=(vuln_id, phase, resume, instruction, custom_name),
            daemon=True,
            name=key,
        )
        with self._lock:
            self._threads[key] = t
        t.start()

    def _run_vuln_phase(
        self,
        vuln_id: int,
        phase: str,
        resume: bool | None = None,
        instruction: str | None = None,
        custom_name: str | None = None,
    ) -> None:
        with SessionLocal() as db:
            sem = self._semaphore(db)
        with sem:
            if phase == "docker":
                self._phase_docker(vuln_id, resume=resume, instruction=instruction)
            elif phase == "poc":
                self._phase_poc(vuln_id, resume=resume, instruction=instruction)
            elif phase == "review":
                self._phase_review(vuln_id)
            elif phase == "enten":
                self._phase_enten(vuln_id)
            elif phase == "tools_builder":
                self._phase_tools_builder(vuln_id, force=True)
            elif phase == "custom":
                if not custom_name:
                    return
                self._phase_custom(vuln_id, custom_name)


pipeline_manager = PipelineManager()
