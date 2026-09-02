"""知识库导出/导入包含 docker 靶场产物。"""

from __future__ import annotations

import json
import zipfile
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.models import Artifact, Base, ComponentJob, Vulnerability
from app.services import kb_pack, paths


def _write_lab(docker: Path) -> None:
    docker.mkdir(parents=True, exist_ok=True)
    (docker / "Dockerfile").write_text("FROM alpine:3.19\n", encoding="utf-8")
    build = docker / "build"
    build.mkdir()
    (build / "app.py").write_text("print('lab')\n", encoding="utf-8")
    (docker / "docker-compose.yml").write_text(
        "services:\n  app:\n    build: .\n",
        encoding="utf-8",
    )
    (docker / "env.json").write_text(
        json.dumps(
            {
                "accepted": True,
                "image": "autopoc/cve-2024-1:latest",
                "container_id": "deadbeefcafebabe",
                "container_name": "autopoc-cve-2024-1",
                "host_port": 18080,
                "container_port": 8080,
                "runtime": "python",
                "target_url": "http://127.0.0.1:18080",
                "status": "running",
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (docker / "failure_reason.md").write_text("旧失败\n", encoding="utf-8")
    logs = docker / "logs"
    logs.mkdir()
    (logs / "docker_1.log").write_text("noise\n", encoding="utf-8")


def _row_for(tmp_path: Path, *, closed: bool = False) -> SimpleNamespace:
    job_id, vuln_id = 7, 9
    work = tmp_path / "jobs" / str(job_id) / "vulns" / str(vuln_id)
    docker = work / "docker"
    poc = work / "poc"
    nuclei = work / "nuclei"
    poc.mkdir(parents=True)
    nuclei.mkdir()
    (work / "report.md").write_text("# 报告\n", encoding="utf-8")
    (poc / "exploit.py").write_text("print(1)\n", encoding="utf-8")
    (nuclei / "t.yaml").write_text("id: t\n", encoding="utf-8")
    _write_lab(docker)
    job = SimpleNamespace(
        id=job_id,
        mode="closed_source" if closed else "natural_language",
        target_url="http://example.test" if closed else None,
    )
    art = SimpleNamespace(
        report_path=str(work / "report.md"),
        poc_path=str(poc),
        nuclei_path=str(nuclei),
        exp_path=None,
        reproduction_result="success",
        nuclei_result="hit",
        notes=None,
    )
    return SimpleNamespace(
        id=vuln_id,
        job_id=job_id,
        identifier="CVE-2024-1",
        title="demo",
        summary=None,
        component="demo",
        vuln_type="rce",
        severity="high",
        aliases=None,
        source_url=None,
        affected_versions=None,
        job=job,
        artifact=art,
        docker_env=None,
    )


def _patch_docker_dir(monkeypatch, tmp_path: Path) -> None:
    def docker_dir(job_id: int, vuln_id: int) -> Path:
        path = tmp_path / "jobs" / str(job_id) / "vulns" / str(vuln_id) / "docker"
        path.mkdir(parents=True, exist_ok=True)
        return path

    monkeypatch.setattr(kb_pack.paths, "docker_dir", docker_dir)


def test_export_includes_dockerfile_and_strips_container_id(tmp_path: Path, monkeypatch) -> None:
    row = _row_for(tmp_path)
    _patch_docker_dir(monkeypatch, tmp_path)
    files, warnings, virtual = kb_pack.collect_kb_entry_files(row, prefix="kb")
    arcs = {arc for arc, _ in files}
    assert "kb/cve-2024-1/docker/Dockerfile" in arcs
    assert "kb/cve-2024-1/docker/build/app.py" in arcs
    assert "kb/cve-2024-1/docker/docker-compose.yml" in arcs
    assert not any(arc.endswith("failure_reason.md") for arc in arcs)
    assert not any("/logs/" in arc for arc in arcs)
    env_arc = "kb/cve-2024-1/docker/env.json"
    assert env_arc in virtual
    meta = json.loads(virtual[env_arc].decode("utf-8"))
    assert "container_id" not in meta
    assert meta["status"] == "absent"
    assert meta["container_name"] == "autopoc-cve-2024-1"
    assert meta["image"] == "autopoc/cve-2024-1:latest"
    assert not any("缺少 docker" in w for w in warnings)


def test_export_skips_large_docker_build_artifacts(tmp_path: Path, monkeypatch) -> None:
    row = _row_for(tmp_path)
    _patch_docker_dir(monkeypatch, tmp_path)
    docker = tmp_path / "jobs" / "7" / "vulns" / "9" / "docker"
    (docker / "build" / "app.jar").write_bytes(b"x" * (6 * 1024 * 1024))
    files, warnings, virtual = kb_pack.collect_kb_entry_files(row, prefix="kb")
    arcs = {arc for arc, _ in files} | set(virtual)
    assert "kb/cve-2024-1/docker/build/app.py" in arcs
    assert not any(arc.endswith("build/app.jar") for arc in arcs)
    assert any("跳过" in w and "构建产物" in w for w in warnings)


def test_export_warns_non_portable_copy_jar_dockerfile(tmp_path: Path, monkeypatch) -> None:
    row = _row_for(tmp_path)
    _patch_docker_dir(monkeypatch, tmp_path)
    docker = tmp_path / "jobs" / "7" / "vulns" / "9" / "docker"
    (docker / "build" / "Dockerfile").write_text(
        "FROM eclipse-temurin:17-jre\nCOPY target/app.jar app.jar\n",
        encoding="utf-8",
    )
    _files, warnings, _virtual = kb_pack.collect_kb_entry_files(row, prefix="kb")
    assert any("多阶段" in w or "start.sh" in w for w in warnings)


def test_export_warns_from_local_autopoc_image(tmp_path: Path, monkeypatch) -> None:
    row = _row_for(tmp_path)
    _patch_docker_dir(monkeypatch, tmp_path)
    docker = tmp_path / "jobs" / "7" / "vulns" / "9" / "docker"
    (docker / "build" / "Dockerfile").write_text(
        "FROM autopoc-ghsa-ggpf-24jw-3fcw:latest\nCOPY build/entrypoint.py /app/entrypoint.py\n",
        encoding="utf-8",
    )
    _files, warnings, _virtual = kb_pack.collect_kb_entry_files(row, prefix="kb")
    assert any("本机私有 autopoc" in w for w in warnings)


def test_export_skips_docker_for_closed_source(tmp_path: Path, monkeypatch) -> None:
    row = _row_for(tmp_path, closed=True)
    _patch_docker_dir(monkeypatch, tmp_path)
    monkeypatch.setattr(
        kb_pack.paths,
        "docs_dir",
        lambda _job_id: tmp_path / "empty-docs",
    )
    files, warnings, virtual = kb_pack.collect_kb_entry_files(row, prefix="kb")
    arcs = {arc for arc, _ in files} | set(virtual)
    assert not any("/docker/" in arc for arc in arcs)
    assert any("docs" in w for w in warnings)


def test_zip_kb_entries_contains_lab(tmp_path: Path, monkeypatch) -> None:
    row = _row_for(tmp_path)
    _patch_docker_dir(monkeypatch, tmp_path)
    data, _warnings = kb_pack.zip_kb_entries([row], root_prefix="kb")
    with zipfile.ZipFile(BytesIO(data), "r") as zf:
        names = set(zf.namelist())
    assert "kb/cve-2024-1/docker/Dockerfile" in names
    assert "kb/cve-2024-1/docker/env.json" in names
    assert "kb/manifest.json" in names
    env = json.loads(zipfile.ZipFile(BytesIO(data)).read("kb/cve-2024-1/docker/env.json"))
    assert "container_id" not in env
    manifest = json.loads(zipfile.ZipFile(BytesIO(data)).read("kb/manifest.json"))
    assert manifest["parts"]["core"] is True
    assert manifest["parts"]["docker"] is True


def test_import_restores_lab_and_docker_env(tmp_path: Path, monkeypatch) -> None:
    jobs_root = tmp_path / "jobs"
    monkeypatch.setattr(paths, "JOBS_DIR", jobs_root)

    entry = tmp_path / "kb" / "cve-2024-1"
    entry.mkdir(parents=True)
    (entry / "meta.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "mode": "natural_language",
                "identifier": "CVE-2024-1",
                "title": "demo",
                "component": "demo",
                "severity": "high",
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (entry / "result.json").write_text(
        json.dumps({"reproduction_result": "success", "nuclei_result": "hit"}) + "\n",
        encoding="utf-8",
    )
    (entry / "report.md").write_text("# 报告\n", encoding="utf-8")
    poc = entry / "poc"
    poc.mkdir()
    (poc / "exploit.py").write_text("print(1)\n", encoding="utf-8")
    nuclei = entry / "nuclei"
    nuclei.mkdir()
    (nuclei / "t.yaml").write_text("id: t\n", encoding="utf-8")
    _write_lab(entry / "docker")

    eng = create_engine(f"sqlite:///{tmp_path / 't.db'}")
    Base.metadata.create_all(bind=eng)
    Session = sessionmaker(bind=eng)
    with Session() as db:
        action, detail = kb_pack.import_kb_entry(entry, db, replace=False)
        assert action == "imported", detail
        db.commit()
        vuln = db.query(Vulnerability).filter(Vulnerability.identifier == "CVE-2024-1").one()
        docker_root = paths.docker_dir(vuln.job_id, vuln.id)
        assert (docker_root / "Dockerfile").is_file()
        assert (docker_root / "build" / "app.py").is_file()
        assert not (docker_root / "failure_reason.md").exists()
        assert not (docker_root / "logs" / "docker_1.log").exists()
        disk_env = json.loads((docker_root / "env.json").read_text(encoding="utf-8"))
        assert "container_id" not in disk_env
        assert disk_env["status"] == "absent"
        env = vuln.docker_env
        assert env is not None
        assert env.container_id is None
        assert env.container_name == "autopoc-cve-2024-1"
        assert env.image == "autopoc/cve-2024-1:latest"
        assert env.host_port == 18080
        assert env.runtime == "python"
        assert env.status == "absent"
        art = db.query(Artifact).filter(Artifact.vulnerability_id == vuln.id).one()
        assert art.reproduction_result == "success"
        job = db.query(ComponentJob).filter(ComponentJob.id == vuln.job_id).one()
        assert job.mode == "natural_language"


def test_export_omits_optional_parts_when_disabled(tmp_path: Path, monkeypatch) -> None:
    row = _row_for(tmp_path)
    _patch_docker_dir(monkeypatch, tmp_path)
    opts = kb_pack.KbExportOptions(docker=False, exp=False, docs=False)
    files, warnings, virtual = kb_pack.collect_kb_entry_files(row, prefix="kb", parts=opts)
    arcs = {arc for arc, _ in files} | set(virtual)
    assert "kb/cve-2024-1/report.md" in arcs
    assert any(arc.endswith("exploit.py") for arc in arcs)
    assert not any("/docker/" in arc for arc in arcs)
    assert not any("缺少 docker" in w for w in warnings)
    meta = json.loads(virtual["kb/cve-2024-1/meta.json"])
    assert meta["export_parts"]["core"] is True
    assert meta["export_parts"]["docker"] is False

    data, _warnings = kb_pack.zip_kb_entries([row], root_prefix="kb", parts=opts)
    with zipfile.ZipFile(BytesIO(data), "r") as zf:
        names = set(zf.namelist())
        manifest = json.loads(zf.read("kb/manifest.json"))
    assert "kb/cve-2024-1/docker/Dockerfile" not in names
    assert "kb/cve-2024-1/report.md" in names
    assert manifest["parts"]["docker"] is False
    assert manifest["parts"]["core"] is True


def test_import_without_docker_does_not_wipe_existing_lab(tmp_path: Path, monkeypatch) -> None:
    jobs_root = tmp_path / "jobs"
    monkeypatch.setattr(paths, "JOBS_DIR", jobs_root)

    def _core(entry: Path, *, title: str, with_docker: bool) -> None:
        entry.mkdir(parents=True, exist_ok=True)
        (entry / "meta.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "mode": "natural_language",
                    "identifier": "CVE-2024-1",
                    "title": title,
                    "component": "demo",
                    "severity": "high",
                    "export_parts": {
                        "core": True,
                        "docker": with_docker,
                        "exp": False,
                        "docs": False,
                    },
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        (entry / "result.json").write_text(
            json.dumps({"reproduction_result": "success", "nuclei_result": "hit"}) + "\n",
            encoding="utf-8",
        )
        (entry / "report.md").write_text(f"# {title}\n", encoding="utf-8")
        poc = entry / "poc"
        poc.mkdir(exist_ok=True)
        (poc / "exploit.py").write_text("print(1)\n", encoding="utf-8")
        nuclei = entry / "nuclei"
        nuclei.mkdir(exist_ok=True)
        (nuclei / "t.yaml").write_text("id: t\n", encoding="utf-8")
        if with_docker:
            _write_lab(entry / "docker")

    first = tmp_path / "kb1" / "cve-2024-1"
    _core(first, title="with-lab", with_docker=True)
    second = tmp_path / "kb2" / "cve-2024-1"
    _core(second, title="core-only", with_docker=False)

    eng = create_engine(f"sqlite:///{tmp_path / 't.db'}")
    Base.metadata.create_all(bind=eng)
    Session = sessionmaker(bind=eng)
    with Session() as db:
        action, detail = kb_pack.import_kb_entry(first, db, replace=False)
        assert action == "imported", detail
        db.commit()
        action, detail = kb_pack.import_kb_entry(second, db, replace=True)
        assert action == "imported", detail
        db.commit()
        vuln = db.query(Vulnerability).filter(Vulnerability.identifier == "CVE-2024-1").one()
        assert vuln.title == "core-only"
        docker_root = paths.docker_dir(vuln.job_id, vuln.id)
        assert (docker_root / "Dockerfile").is_file()
        assert (docker_root / "build" / "app.py").is_file()
        env = vuln.docker_env
        assert env is not None
        assert env.image == "autopoc/cve-2024-1:latest"
        report = paths.report_path(vuln.job_id, vuln.id)
        assert report.read_text(encoding="utf-8").startswith("# core-only")

