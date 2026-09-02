"""跨机器迁移：SQLite 快照 / 合并不应因 WAL 或 ATTACH 锁失败。"""

from __future__ import annotations

import io
import sqlite3
import tarfile
from pathlib import Path

from app.api import migration


def _make_db(path: Path, *, value: str, wal: bool = False) -> None:
    conn = sqlite3.connect(str(path))
    try:
        if wal:
            conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, v TEXT)")
        conn.execute("INSERT INTO items (id, v) VALUES (1, ?)", (value,))
        conn.commit()
    finally:
        conn.close()


def _read_v(path: Path) -> str:
    conn = sqlite3.connect(str(path))
    try:
        return conn.execute("SELECT v FROM items WHERE id=1").fetchone()[0]
    finally:
        conn.close()


def test_merge_sqlite_wal_source_after_writes(tmp_path: Path) -> None:
    src = tmp_path / "src.db"
    dst = tmp_path / "dst.db"
    _make_db(src, value="from-src", wal=True)
    _make_db(dst, value="from-dst")

    conn = sqlite3.connect(str(src))
    conn.execute("UPDATE items SET v='written-wal'")
    conn.commit()
    conn.close()

    migration._merge_sqlite(src, dst)
    assert _read_v(dst) == "written-wal"


def _add_job_tables(path: Path, *, status: str) -> None:
    conn = sqlite3.connect(str(path))
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS component_jobs "
            "(id INTEGER PRIMARY KEY, status TEXT, error TEXT)"
        )
        conn.execute(
            "INSERT OR REPLACE INTO component_jobs (id, status, error) VALUES (1, ?, '')",
            (status,),
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS vulnerabilities "
            "(id INTEGER PRIMARY KEY, status TEXT, error TEXT)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS phase_runs "
            "(id INTEGER PRIMARY KEY, status TEXT, error TEXT)"
        )
        conn.commit()
    finally:
        conn.close()


def test_install_then_reset_does_not_lock_wal_source(tmp_path: Path) -> None:
    """旧逻辑会先 UPDATE 源库再 ATTACH AS src，WAL 下会报 database src is locked。"""
    src = tmp_path / "src.db"
    dst = tmp_path / "dst.db"
    _make_db(src, value="src", wal=True)
    _make_db(dst, value="dst")
    _add_job_tables(src, status="processing")
    _add_job_tables(dst, status="completed")

    migration._install_sqlite(src, dst, merge=True)
    migration._reset_running_states(dst)
    assert _read_v(dst) == "src"

    conn = sqlite3.connect(str(dst))
    try:
        status = conn.execute("SELECT status FROM component_jobs WHERE id=1").fetchone()[0]
    finally:
        conn.close()
    assert status == "failed"


def test_snapshot_sqlite_while_source_is_open(tmp_path: Path) -> None:
    src = tmp_path / "live.db"
    snap = tmp_path / "snap.db"
    _make_db(src, value="committed", wal=True)
    holder = sqlite3.connect(str(src))
    holder.execute("INSERT INTO items (id, v) VALUES (2, 'uncommitted')")
    try:
        migration._snapshot_sqlite(src, snap)
        assert _read_v(snap) == "committed"
        snap_conn = sqlite3.connect(str(snap))
        try:
            ids = snap_conn.execute("SELECT id FROM items").fetchall()
        finally:
            snap_conn.close()
        assert ids == [(1,)]
    finally:
        holder.rollback()
        holder.close()


def test_export_uses_sqlite_snapshot(tmp_path: Path, monkeypatch) -> None:
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    db = data_dir / "app.db"
    _make_db(db, value="ok", wal=True)
    (data_dir / "memory" / "poc").mkdir(parents=True)
    (data_dir / "memory" / "poc" / "x.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(migration, "DATA_DIR", data_dir)

    archive = migration._build_tar_bytes()
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        names = tar.getnames()
        assert "app.db" in names
        assert "memory/poc/x.json" in names
        tar.extract("app.db", path=tmp_path / "extracted")
    assert _read_v(tmp_path / "extracted" / "app.db") == "ok"
