from __future__ import annotations

from pathlib import Path

from sqlalchemy.orm import Session

from ...models import ComponentJob, PhaseRun, Vulnerability
from .util import utcnow


class PhaseRunMixin:
    def _create_phase_run(
        self,
        db: Session,
        *,
        phase: str,
        job_id: int | None,
        vulnerability_id: int | None,
        log_path: Path,
    ) -> PhaseRun:
        run = PhaseRun(
            job_id=job_id,
            vulnerability_id=vulnerability_id,
            phase=phase,
            status="running",
            log_path=str(log_path),
            started_at=utcnow(),
        )
        db.add(run)
        db.commit()
        db.refresh(run)
        return run

    @staticmethod
    def _tokens_from_result(result: object) -> dict[str, int]:
        tin = int(getattr(result, "tokens_input", 0) or 0)
        tout = int(getattr(result, "tokens_output", 0) or 0)
        tcached = int(getattr(result, "tokens_cached", 0) or 0)
        total = int(getattr(result, "tokens_total", 0) or 0)
        if total <= 0 and (tin or tout):
            total = tin + tout
        oin = int(getattr(result, "tokens_observer_input", 0) or 0)
        oout = int(getattr(result, "tokens_observer_output", 0) or 0)
        ocached = int(getattr(result, "tokens_observer_cached", 0) or 0)
        ototal = int(getattr(result, "tokens_observer_total", 0) or 0)
        if ototal <= 0 and (oin or oout):
            ototal = oin + oout
        return {
            "tokens_input": tin,
            "tokens_output": tout,
            "tokens_cached": tcached,
            "tokens_total": total,
            "tokens_observer_input": oin,
            "tokens_observer_output": oout,
            "tokens_observer_cached": ocached,
            "tokens_observer_total": ototal,
        }

    def _finish_phase_run(
        self,
        db: Session,
        run: PhaseRun,
        *,
        status: str,
        exit_code: int | None,
        session_id: str | None,
        error: str | None = None,
        tokens_input: int | None = None,
        tokens_output: int | None = None,
        tokens_cached: int | None = None,
        tokens_total: int | None = None,
        tokens_observer_input: int | None = None,
        tokens_observer_output: int | None = None,
        tokens_observer_cached: int | None = None,
        tokens_observer_total: int | None = None,
    ) -> None:
        run.status = status
        run.exit_code = exit_code
        if session_id:
            run.codex_session = session_id
        run.error = error
        if tokens_input is not None:
            run.tokens_input = int(tokens_input)
        if tokens_output is not None:
            run.tokens_output = int(tokens_output)
        if tokens_cached is not None:
            run.tokens_cached = int(tokens_cached)
        if tokens_total is not None:
            run.tokens_total = int(tokens_total)
        elif tokens_input is not None or tokens_output is not None:
            run.tokens_total = int(tokens_input or 0) + int(tokens_output or 0)
        if tokens_observer_input is not None:
            run.tokens_observer_input = int(tokens_observer_input)
        if tokens_observer_output is not None:
            run.tokens_observer_output = int(tokens_observer_output)
        if tokens_observer_cached is not None:
            run.tokens_observer_cached = int(tokens_observer_cached)
        if tokens_observer_total is not None:
            run.tokens_observer_total = int(tokens_observer_total)
        elif tokens_observer_input is not None or tokens_observer_output is not None:
            run.tokens_observer_total = int(tokens_observer_input or 0) + int(
                tokens_observer_output or 0
            )
        run.finished_at = utcnow()
        db.commit()

    def _close_stale_discover_runs(
        self, db: Session, job: ComponentJob, salvage_session: str | None
    ) -> None:
        self._close_stale_job_phase_runs(
            db, job, "discover", salvage_session=salvage_session
        )

    def _close_stale_discover_ghsa_runs(self, db: Session, job: ComponentJob) -> None:
        self._close_stale_job_phase_runs(db, job, "discover_ghsa", salvage_session=None)

    def _close_stale_job_phase_runs(
        self,
        db: Session,
        job: ComponentJob,
        phase: str,
        *,
        salvage_session: str | None,
    ) -> None:
        stale = (
            db.query(PhaseRun)
            .filter(
                PhaseRun.job_id == job.id,
                PhaseRun.phase == phase,
                PhaseRun.status == "running",
            )
            .all()
        )
        for old in stale:
            if salvage_session and not old.codex_session:
                old.codex_session = salvage_session
            old.status = "interrupted"
            old.error = old.error or "阶段中断"
            old.finished_at = utcnow()
        if stale:
            db.commit()

    def _close_stale_phase_runs(
        self,
        db: Session,
        vuln: Vulnerability,
        phase: str,
        salvage_session: str | None,
    ) -> None:
        stale = (
            db.query(PhaseRun)
            .filter(
                PhaseRun.vulnerability_id == vuln.id,
                PhaseRun.phase == phase,
                PhaseRun.status == "running",
            )
            .all()
        )
        for old in stale:
            if salvage_session and not old.codex_session:
                old.codex_session = salvage_session
            old.status = "interrupted"
            old.error = old.error or "阶段中断"
            old.finished_at = utcnow()
        if stale:
            db.commit()
