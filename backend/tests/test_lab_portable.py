"""docker/ 可迁移性静态检查。"""

from __future__ import annotations

import json
from pathlib import Path

from app.services.lab_portable import assess_lab_portability, persist_portable_report


def _write_env(work: Path, **extra: object) -> None:
    payload = {
        "accepted": True,
        "runtime": "python",
        "image": "python:3.12",
        "container_name": "autopoc-cve-2024-1",
        "host_port": 18080,
        "container_port": 8000,
        "status": "running",
    }
    payload.update(extra)
    (work / "env.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def test_public_from_with_local_image_tag_is_portable(tmp_path: Path) -> None:
    """env.json 可以是 autopoc-* 本地 tag，只要 Dockerfile FROM 是公开镜像。"""
    work = tmp_path / "docker"
    work.mkdir()
    _write_env(work, image="autopoc-cve-2024-1:latest")
    (work / "Dockerfile").write_text(
        "FROM python:3.12\nRUN pip install demo==1.0\n",
        encoding="utf-8",
    )
    report = assess_lab_portability(work)
    assert report.ok, report.errors


def test_from_local_autopoc_is_not_portable(tmp_path: Path) -> None:
    work = tmp_path / "docker"
    work.mkdir()
    _write_env(work, image="autopoc-ghsa-ggpf-24jw-3fcw:latest")
    (work / "build").mkdir()
    (work / "build" / "entrypoint.py").write_text("print(1)\n", encoding="utf-8")
    (work / "build" / "Dockerfile").write_text(
        "FROM autopoc-ghsa-ggpf-24jw-3fcw:latest\nCOPY build/entrypoint.py /app/e.py\n",
        encoding="utf-8",
    )
    report = assess_lab_portability(work)
    assert not report.ok
    assert any("本机私有镜像" in e for e in report.errors)
    merged = persist_portable_report(work, report)
    assert merged["accepted"] is False
    assert merged["portable"] is False
    assert "不可迁移" in str(merged.get("notes") or "")


def test_copy_host_jar_without_multistage_fails(tmp_path: Path) -> None:
    work = tmp_path / "docker"
    work.mkdir()
    _write_env(work)
    (work / "Dockerfile").write_text(
        "FROM eclipse-temurin:17-jre\nCOPY app.jar /app.jar\n",
        encoding="utf-8",
    )
    (work / "app.jar").write_bytes(b"x")
    report = assess_lab_portability(work)
    assert not report.ok
    assert any("jar" in e.lower() for e in report.errors)


def test_compose_with_build_allows_local_image_name(tmp_path: Path) -> None:
    work = tmp_path / "docker"
    work.mkdir()
    _write_env(work)
    (work / "Dockerfile").write_text("FROM python:3.12\n", encoding="utf-8")
    (work / "docker-compose.yml").write_text(
        "services:\n  app:\n    build: .\n    image: autopoc-cve-2024-1:latest\n",
        encoding="utf-8",
    )
    report = assess_lab_portability(work)
    assert report.ok, report.errors
    assert report.recipe == "compose"


def test_compose_autopoc_image_without_build_fails(tmp_path: Path) -> None:
    work = tmp_path / "docker"
    work.mkdir()
    _write_env(work)
    (work / "docker-compose.yml").write_text(
        "services:\n  app:\n    image: autopoc-cve-2024-1:latest\n",
        encoding="utf-8",
    )
    report = assess_lab_portability(work)
    assert not report.ok
    assert any("没有 build" in e for e in report.errors)


def test_missing_recipe_fails(tmp_path: Path) -> None:
    work = tmp_path / "docker"
    work.mkdir()
    _write_env(work)
    report = assess_lab_portability(work)
    assert not report.ok
    assert any("Dockerfile" in e for e in report.errors)


def test_private_base_errors_ignores_public_from(tmp_path: Path) -> None:
    work = tmp_path / "docker"
    work.mkdir()
    _write_env(work, image="autopoc-cve-2024-1:latest")
    (work / "Dockerfile").write_text("FROM python:3.12\nRUN pip install x==1\n", encoding="utf-8")
    from app.services.lab_portable import private_base_errors

    assert private_base_errors(work) == []


def test_fail_private_base_labs_demotes_completed(tmp_path: Path, monkeypatch) -> None:
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from app.models import Base, ComponentJob, Vulnerability
    from app.services import paths
    from app.services.lab_portable import fail_private_base_labs

    jobs_root = tmp_path / "jobs"
    monkeypatch.setattr(paths, "JOBS_DIR", jobs_root)

    eng = create_engine(f"sqlite:///{tmp_path / 't.db'}")
    Base.metadata.create_all(bind=eng)
    Session = sessionmaker(bind=eng)
    with Session() as db:
        job = ComponentJob(component="vllm", status="done", mode="natural_language")
        db.add(job)
        db.commit()
        db.refresh(job)
        ok = Vulnerability(
            job_id=job.id,
            identifier="CVE-OK",
            title="ok",
            severity="high",
            status="completed",
        )
        bad = Vulnerability(
            job_id=job.id,
            identifier="GHSA-BAD",
            title="bad",
            severity="high",
            status="completed",
        )
        busy = Vulnerability(
            job_id=job.id,
            identifier="CVE-BUSY",
            title="busy",
            severity="high",
            status="poc_running",
        )
        db.add_all([ok, bad, busy])
        db.commit()
        db.refresh(ok)
        db.refresh(bad)
        db.refresh(busy)

        work_ok = jobs_root / str(job.id) / "vulns" / str(ok.id) / "docker"
        work_ok.mkdir(parents=True)
        _write_env(work_ok)
        (work_ok / "Dockerfile").write_text("FROM python:3.12\n", encoding="utf-8")

        work_bad = jobs_root / str(job.id) / "vulns" / str(bad.id) / "docker"
        work_bad.mkdir(parents=True)
        _write_env(work_bad, image="autopoc-ghsa-bad:latest")
        (work_bad / "Dockerfile").write_text(
            "FROM autopoc-ghsa-bad:latest\nCMD [\"python\"]\n",
            encoding="utf-8",
        )

        work_busy = jobs_root / str(job.id) / "vulns" / str(busy.id) / "docker"
        work_busy.mkdir(parents=True)
        _write_env(work_busy)
        (work_busy / "Dockerfile").write_text(
            "FROM autopoc-busy:latest\nCMD [\"python\"]\n",
            encoding="utf-8",
        )

        marked = fail_private_base_labs(db)
        db.refresh(ok)
        db.refresh(bad)
        db.refresh(busy)

    assert [row["identifier"] for row in marked] == ["GHSA-BAD"]
    assert ok.status == "completed"
    assert bad.status == "failed"
    assert "不可迁移" in (bad.error or "")
    assert busy.status == "poc_running"
    assert (work_bad / "failure_reason.md").is_file()
    env = json.loads((work_bad / "env.json").read_text(encoding="utf-8"))
    assert env.get("accepted") is False
    assert env.get("portable") is False
