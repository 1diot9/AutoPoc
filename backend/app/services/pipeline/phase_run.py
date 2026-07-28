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

    def _finish_phase_run(
        self,
        db: Session,
        run: PhaseRun,
        *,
        status: str,
        exit_code: int | None,
        session_id: str | None,
        error: str | None = None,
    ) -> None:
        run.status = status
        run.exit_code = exit_code
        if session_id:
            run.codex_session = session_id
        run.error = error
        run.finished_at = utcnow()
        db.commit()

    def _close_stale_discover_runs(
        self, db: Session, job: ComponentJob, salvage_session: str | None
    ) -> None:
        stale = (
            db.query(PhaseRun)
            .filter(
                PhaseRun.job_id == job.id,
                PhaseRun.phase == "discover",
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
