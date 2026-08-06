"""漏洞恢复初始状态：清盘 helper。"""

from pathlib import Path

from app.services import paths


def test_clear_vuln_workdir_wipes_and_recreates(tmp_path: Path, monkeypatch) -> None:
    job_id, vuln_id = 1, 42
    root = tmp_path / "jobs" / str(job_id) / "vulns" / str(vuln_id)
    (root / "poc").mkdir(parents=True)
    (root / "report.md").write_text("旧报告", encoding="utf-8")
    (root / "poc" / "x.py").write_text("print(1)", encoding="utf-8")

    monkeypatch.setattr(
        "app.services.paths.vuln_dir",
        lambda j, v: tmp_path / "jobs" / str(j) / "vulns" / str(v),
    )

    assert paths.clear_vuln_workdir(job_id, vuln_id) is True
    assert root.is_dir()
    assert list(root.iterdir()) == []
    assert not (root / "report.md").exists()


def test_clear_vuln_workdir_missing_still_creates(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(
        "app.services.paths.vuln_dir",
        lambda j, v: tmp_path / "jobs" / str(j) / "vulns" / str(v),
    )
    assert paths.clear_vuln_workdir(9, 9) is False
    assert (tmp_path / "jobs" / "9" / "vulns" / "9").is_dir()
