"""首次空库自动导入 autopoc-kb-completed.zip（不触碰本机 app.db 数据）。"""

from pathlib import Path

from app.services import kb_pack
from app.services.kb_pack import KbImportStats


def test_seed_kb_zip_path_name() -> None:
    assert kb_pack.SEED_KB_ZIP_NAME == "autopoc-kb-completed.zip"
    assert kb_pack.seed_kb_zip_path().name == "autopoc-kb-completed.zip"


def test_import_seed_skips_when_db_not_empty(monkeypatch) -> None:
    calls: list[int] = []
    monkeypatch.setattr(kb_pack, "vuln_count", lambda _db: 3)
    monkeypatch.setattr(
        kb_pack,
        "import_kb_zip",
        lambda *_a, **_k: calls.append(1) or KbImportStats(imported=1),
    )
    assert kb_pack.import_seed_kb_zip_if_empty(object()) is None  # type: ignore[arg-type]
    assert calls == []


def test_import_seed_missing_zip_warns(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(kb_pack, "vuln_count", lambda _db: 0)
    missing = tmp_path / "autopoc-kb-completed.zip"
    monkeypatch.setattr(kb_pack, "seed_kb_zip_path", lambda: missing)
    stats = kb_pack.import_seed_kb_zip_if_empty(object())  # type: ignore[arg-type]
    assert stats is not None
    assert stats.imported == 0
    assert any("不存在" in w for w in stats.warnings)


def test_import_seed_reads_zip_when_empty(monkeypatch, tmp_path: Path) -> None:
    zip_path = tmp_path / "autopoc-kb-completed.zip"
    zip_path.write_bytes(b"PK\x03\x04fake")
    seen: list[bytes] = []

    monkeypatch.setattr(kb_pack, "vuln_count", lambda _db: 0)
    monkeypatch.setattr(kb_pack, "seed_kb_zip_path", lambda: zip_path)

    def fake_import(data: bytes, _db, *, replace: bool = False) -> KbImportStats:
        seen.append(data)
        assert replace is False
        return KbImportStats(imported=2)

    monkeypatch.setattr(kb_pack, "import_kb_zip", fake_import)
    stats = kb_pack.import_seed_kb_zip_if_empty(object())  # type: ignore[arg-type]
    assert stats is not None
    assert stats.imported == 2
    assert seen == [b"PK\x03\x04fake"]
