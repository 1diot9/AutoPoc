"""Tools Builder token aggregation in metrics."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.models import Base, ComponentJob, PhaseRun, Vulnerability
from app.services import metrics


def test_phase_tokens_include_tools_builder(tmp_path) -> None:
    eng = create_engine(f"sqlite:///{tmp_path / 't.db'}")
    Base.metadata.create_all(bind=eng)
    Session = sessionmaker(bind=eng)
    now = datetime.now(timezone.utc)

    with Session() as db:
        job = ComponentJob(component="test", status="done", mode="natural_language")
        db.add(job)
        db.commit()
        db.refresh(job)
        vuln = Vulnerability(
            job_id=job.id,
            identifier="CVE-TEST-TOKENS",
            title="t",
            severity="high",
            status="completed",
        )
        db.add(vuln)
        db.commit()
        db.refresh(vuln)
        db.add(
            PhaseRun(
                job_id=job.id,
                vulnerability_id=vuln.id,
                phase="tools_builder",
                status="succeeded",
                started_at=now,
                finished_at=now,
                tokens_input=10,
                tokens_output=20,
                tokens_cached=2,
                tokens_total=30,
            )
        )
        db.add(
            PhaseRun(
                job_id=job.id,
                vulnerability_id=vuln.id,
                phase="poc",
                status="succeeded",
                started_at=now,
                finished_at=now,
                tokens_input=5,
                tokens_output=5,
                tokens_total=10,
            )
        )
        db.commit()
        vid = vuln.id

        toks = metrics.phase_tokens(db, vid)
        assert toks["tools_builder"] == 30
        assert toks["poc"] == 10
        detail = metrics.phase_tokens_detail(db, vid)
        assert detail["phases"]["tools_builder"]["total"] == 30
        assert detail["roles"]["tools_builder"]["total"] == 30
        assert detail["total"]["total"] == 40
