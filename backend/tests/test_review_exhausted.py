"""审核打回超限后应标记 failed，而不是强制 completed。"""

from __future__ import annotations

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.models import AppSettings, Base, ComponentJob, Vulnerability
from app.services.pipeline.manager import PipelineManager
from app.services.pipeline.review import (
    REVIEW_EXHAUSTED_ERROR_MARK,
    is_review_exhausted_failure,
)
from app.services.pipeline import poc as poc_mod


def test_is_review_exhausted_failure() -> None:
    assert is_review_exhausted_failure(
        "failed", f"{REVIEW_EXHAUSTED_ERROR_MARK}（2/2）：nuclei 过宽"
    )
    assert not is_review_exhausted_failure("failed", "poc phase failed")
    assert not is_review_exhausted_failure(
        "completed", f"{REVIEW_EXHAUSTED_ERROR_MARK}（2/2）"
    )
    assert not is_review_exhausted_failure("review_rejected", "审核打回（1/2）")


def _session(tmp_path):
    eng = create_engine(f"sqlite:///{tmp_path / 't.db'}")
    Base.metadata.create_all(bind=eng)
    return sessionmaker(bind=eng)


def _seed(Session, *, rounds: int, max_rejects: int = 2) -> int:
    with Session() as db:
        db.add(
            AppSettings(
                reviewer_enabled=True,
                review_max_rejects=max_rejects,
            )
        )
        job = ComponentJob(component="test", status="done", mode="natural_language")
        db.add(job)
        db.commit()
        db.refresh(job)
        vuln = Vulnerability(
            job_id=job.id,
            identifier="CVE-TEST-REVIEW",
            title="t",
            severity="high",
            status="pending_review",
            review_rounds=rounds,
            review_forced_pass=False,
        )
        db.add(vuln)
        db.commit()
        db.refresh(vuln)
        return int(vuln.id)


def _patch_finalize(monkeypatch, tmp_path, Session, *, review: dict) -> PipelineManager:
    monkeypatch.setattr(poc_mod, "SessionLocal", Session)
    monkeypatch.setattr(poc_mod, "record_vuln_outcome", lambda *a, **k: None)
    monkeypatch.setattr(
        poc_mod.live_log,
        "append_vuln",
        lambda *a, **k: None,
    )
    work = tmp_path / "poc"
    work.mkdir()
    monkeypatch.setattr(poc_mod.paths, "poc_dir", lambda *a, **k: work)
    monkeypatch.setattr(
        poc_mod.paths, "clear_vuln_failure_reasons", lambda *a, **k: []
    )
    monkeypatch.setattr(poc_mod.paths, "clear_review_artifacts", lambda *a, **k: [])
    pm = PipelineManager()
    pm._phase_review = lambda *a, **k: review  # type: ignore[method-assign]
    pm._publish_poc_memory_after_review = lambda *a, **k: None  # type: ignore[method-assign]
    return pm


def test_review_under_max_stays_rejected(tmp_path, monkeypatch) -> None:
    Session = _session(tmp_path)
    vuln_id = _seed(Session, rounds=0, max_rejects=2)
    pm = _patch_finalize(
        monkeypatch,
        tmp_path,
        Session,
        review={"verdict": "reject", "reasons": ["nuclei 过宽"]},
    )
    assert pm._finalize_poc_with_review(vuln_id) is False
    with Session() as db:
        vuln = db.get(Vulnerability, vuln_id)
        assert vuln is not None
        assert vuln.status == "review_rejected"
        assert vuln.review_rounds == 1
        assert vuln.review_forced_pass is False


def test_review_at_max_marks_failed(tmp_path, monkeypatch) -> None:
    Session = _session(tmp_path)
    vuln_id = _seed(Session, rounds=1, max_rejects=2)
    pm = _patch_finalize(
        monkeypatch,
        tmp_path,
        Session,
        review={"verdict": "reject", "reasons": ["PoC 绑死靶场"]},
    )
    assert pm._finalize_poc_with_review(vuln_id) is False
    with Session() as db:
        vuln = db.get(Vulnerability, vuln_id)
        assert vuln is not None
        assert vuln.status == "failed"
        assert vuln.review_rounds == 2
        assert vuln.review_forced_pass is False
        assert REVIEW_EXHAUSTED_ERROR_MARK in (vuln.error or "")
        assert is_review_exhausted_failure(vuln.status, vuln.error)


def test_review_pass_still_completed(tmp_path, monkeypatch) -> None:
    Session = _session(tmp_path)
    vuln_id = _seed(Session, rounds=1, max_rejects=2)
    pm = _patch_finalize(
        monkeypatch,
        tmp_path,
        Session,
        review={"verdict": "pass", "notes": "ok"},
    )
    assert pm._finalize_poc_with_review(vuln_id) is True
    with Session() as db:
        vuln = db.get(Vulnerability, vuln_id)
        assert vuln is not None
        assert vuln.status == "completed"
        assert vuln.review_forced_pass is False
        assert vuln.error is None
