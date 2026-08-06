"""PoC Memory v2：候选、筛选、发布和降级路径回归。"""

import io
import json
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from app.api import migration
from app.services import paths, poc_memory
from app.services.pipeline.util import poc_has_poc_files


def _candidate(version: str = "3.11.3") -> dict:
    return {
        "schema": 1,
        "validated_versions": [version],
        "prerequisites": ["确认运行时版本与当前漏洞公告一致"],
        "does_not_apply": ["版本或宿主暴露面不同"],
        "reusable_diagnosis": ["先运行无害表达式确认漏洞原语可达"],
        "pitfalls": ["不要把历史案例当作默认前提"],
    }


def _set_memory_root(monkeypatch, tmp_path: Path) -> Path:
    root = tmp_path / "memory" / "poc"
    monkeypatch.setattr(paths, "poc_memory_dir", lambda: root)
    return root


def test_candidate_publishes_immutable_entry_and_filters_version(
    tmp_path: Path, monkeypatch
) -> None:
    _set_memory_root(monkeypatch, tmp_path)
    work = tmp_path / "work"
    work.mkdir()
    (work / poc_memory.CANDIDATE_FILE_NAME).write_text(
        json.dumps(_candidate()), encoding="utf-8"
    )

    ready = poc_memory.prepare_candidate_after_success(
        work, component="vm2", phase_run_id=10
    )
    assert ready == {"action": "candidate_ready", "candidate": "memory_candidate.json"}

    stale = poc_memory.publish_candidate_after_review(
        work,
        component="vm2",
        identifier="CVE-2026-00001",
        vulnerability_id=1,
        phase_run_id=11,
        runtime="nodejs",
        vuln_type="rce",
    )
    assert stale == {"action": "candidate_skipped", "reason": "候选不属于当前成功的 PoC 阶段"}

    first = poc_memory.publish_candidate_after_review(
        work,
        component="vm2",
        identifier="CVE-2026-00001",
        vulnerability_id=1,
        phase_run_id=10,
        runtime="nodejs",
        vuln_type="rce",
    )
    second = poc_memory.publish_candidate_after_review(
        work,
        component="vm2",
        identifier="CVE-2026-00002",
        vulnerability_id=2,
        phase_run_id=10,
        runtime="nodejs",
        vuln_type="rce",
    )

    assert first and first["action"] == "published"
    assert second and second["action"] == "published"
    assert first["docs"] != second["docs"]
    assert len(poc_memory.list_docs("vm2")) == 2
    assert len(
        poc_memory.select_entries(
            "vm2",
            runtime="nodejs",
            vuln_type="rce",
            affected_versions="<=3.11.3",
        )
    ) == 2
    assert not poc_memory.select_entries(
        "vm2",
        runtime="nodejs",
        vuln_type="rce",
        affected_versions="<=3.10.5",
    )
    reader = tmp_path / "reader"
    reader.mkdir()
    assert poc_memory.link_component_memory(reader, "vm2")
    catalog = poc_memory.format_memory_catalog_context(
        "vm2",
        runtime="nodejs",
        vuln_type="rce",
        affected_versions="<=3.11.3",
        work=reader,
    )
    assert "_memory/" in catalog
    copied = next((reader / "_memory").glob("*.json"))
    original = next(
        (tmp_path / "memory" / "poc" / "v2" / "vm2" / "entries").glob("*.json")
    )
    copied.write_text("{}", encoding="utf-8")
    assert json.loads(original.read_text(encoding="utf-8"))["status"] == "active"


def test_candidate_rejects_cve_specific_exploit_detail(tmp_path: Path, monkeypatch) -> None:
    _set_memory_root(monkeypatch, tmp_path)
    work = tmp_path / "work"
    work.mkdir()
    invalid = _candidate()
    invalid["pitfalls"] = ["CVE-2026-12345 的 payload 不可复用"]
    (work / poc_memory.CANDIDATE_FILE_NAME).write_text(
        json.dumps(invalid), encoding="utf-8"
    )

    result = poc_memory.prepare_candidate_after_success(
        work, component="vm2", phase_run_id=10
    )
    assert result and result["action"] == "candidate_skipped"
    assert "CVE" in str(result["reason"])
    assert poc_memory.list_docs("vm2") == []


def test_unknown_component_and_private_view_do_not_create_poc_output(
    tmp_path: Path, monkeypatch
) -> None:
    _set_memory_root(monkeypatch, tmp_path)
    work = tmp_path / "work"
    work.mkdir()
    assert poc_memory.link_component_memory(work, None) is None
    assert not (work / "memory_dir_path.txt").exists()

    view = poc_memory.link_component_memory(work, "vm2")
    assert view == work / "_memory"
    assert view.is_dir() and not view.is_symlink()
    (work / "memory_dir_path.txt").write_text("/tmp/memory", encoding="utf-8")
    assert poc_has_poc_files(work) is False


def test_migration_export_includes_memory(tmp_path: Path, monkeypatch) -> None:
    data_dir = tmp_path / "data"
    (data_dir / "memory" / "poc" / "v2").mkdir(parents=True)
    (data_dir / "memory" / "poc" / "v2" / "entry.json").write_text(
        "{}", encoding="utf-8"
    )
    monkeypatch.setattr(migration, "DATA_DIR", data_dir)

    archive = migration._build_tar_bytes()
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        assert "memory/poc/v2/entry.json" in tar.getnames()


def test_publish_without_ready_record_is_silent(tmp_path: Path, monkeypatch) -> None:
    _set_memory_root(monkeypatch, tmp_path)
    work = tmp_path / "work"
    work.mkdir()
    assert (
        poc_memory.publish_candidate_after_review(
            work,
            component="vm2",
            identifier="CVE-2026-00001",
            vulnerability_id=1,
            phase_run_id=10,
            runtime="nodejs",
            vuln_type="rce",
        )
        is None
    )


def test_poc_wall_seconds_sums_interrupted_and_running() -> None:
    now = datetime(2026, 8, 6, 12, 0, tzinfo=timezone.utc)
    runs = [
        SimpleNamespace(
            id=1,
            started_at=now - timedelta(seconds=1000),
            finished_at=now - timedelta(seconds=500),
            status="interrupted",
        ),
        SimpleNamespace(
            id=2,
            started_at=now - timedelta(seconds=400),
            finished_at=None,
            status="running",
        ),
        SimpleNamespace(
            id=3,
            started_at=now - timedelta(seconds=50),
            finished_at=None,
            status="running",
        ),
    ]
    # 仅计入已结束 + 指定进行中 run_id=2（400s），忽略另一条 running
    wall = poc_memory.poc_wall_seconds_from_runs(
        runs, now=now, include_run_id=2
    )
    assert wall == 900.0


def test_should_write_poc_memory_by_wall_time(tmp_path: Path, monkeypatch) -> None:
    work = tmp_path / "work"
    work.mkdir()
    now = datetime(2026, 8, 6, 12, 0, tzinfo=timezone.utc)
    runs = [
        SimpleNamespace(
            id=1,
            started_at=now - timedelta(seconds=1200),
            finished_at=now - timedelta(seconds=200),
            status="interrupted",
        ),
        SimpleNamespace(
            id=2,
            started_at=now - timedelta(seconds=900),
            finished_at=None,
            status="running",
        ),
    ]

    class _Query:
        def filter(self, *args, **kwargs):
            return self

        def all(self):
            return runs

        def count(self):
            return 0

    class _Db:
        def query(self, *args, **kwargs):
            return _Query()

    write, reason = poc_memory.should_write_poc_memory(
        work,
        vuln_id=427,
        db=_Db(),
        now=now,
        include_run_id=2,
        min_wall_seconds=1800,
    )
    assert write is True
    assert reason == "wall_time"

    write_short, reason_short = poc_memory.should_write_poc_memory(
        work,
        vuln_id=427,
        db=_Db(),
        now=now,
        include_run_id=2,
        min_wall_seconds=5000,
    )
    assert write_short is False
    assert reason_short is None


def test_should_write_poc_memory_by_failure_reason(tmp_path: Path, monkeypatch) -> None:
    work = tmp_path / "work"
    work.mkdir()
    fr = work / "failure_reason.md"
    fr.write_text("prior fail", encoding="utf-8")
    monkeypatch.setattr(paths, "failure_reason_path", lambda _work: fr)
    write, reason = poc_memory.should_write_poc_memory(
        work, vuln_id=1, db=None
    )
    assert write is True
    assert reason == "prior_failure"
