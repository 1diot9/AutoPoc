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


def test_merge_sqlite_aligns_columns_when_alter_order_differs(tmp_path: Path) -> None:
    """旧库 ALTER 把新列加在表尾，新机器按模型顺序建表。SELECT * 会把 NULL 写进 created_at。"""
    src = tmp_path / "src.db"
    dst = tmp_path / "dst.db"
    src_conn = sqlite3.connect(str(src))
    src_conn.executescript(
        """
        CREATE TABLE component_jobs (
          id INTEGER PRIMARY KEY,
          component VARCHAR(256) NOT NULL,
          status VARCHAR(64) NOT NULL,
          error TEXT,
          created_at DATETIME NOT NULL,
          updated_at DATETIME NOT NULL
        );
        ALTER TABLE component_jobs ADD COLUMN mode VARCHAR(32) DEFAULT 'natural_language';
        ALTER TABLE component_jobs ADD COLUMN input_text TEXT;
        ALTER TABLE component_jobs ADD COLUMN auto_mode BOOLEAN DEFAULT 0;
        ALTER TABLE component_jobs ADD COLUMN auto_summary TEXT;
        ALTER TABLE component_jobs ADD COLUMN target_url VARCHAR(1024);
        INSERT INTO component_jobs (
          id, component, status, error, created_at, updated_at,
          mode, input_text, auto_mode, auto_summary, target_url
        ) VALUES (
          7, 'jetty', 'completed', NULL, '2024-01-01', '2024-02-02',
          'natural_language', 'find jetty', 0, NULL, NULL
        );
        """
    )
    src_conn.commit()
    src_conn.close()

    dst_conn = sqlite3.connect(str(dst))
    dst_conn.executescript(
        """
        CREATE TABLE component_jobs (
          id INTEGER PRIMARY KEY,
          component VARCHAR(256) NOT NULL,
          mode VARCHAR(32) NOT NULL,
          input_text TEXT,
          target_url VARCHAR(1024),
          auto_mode BOOLEAN NOT NULL,
          auto_summary TEXT,
          status VARCHAR(64) NOT NULL,
          error TEXT,
          created_at DATETIME NOT NULL,
          updated_at DATETIME NOT NULL
        );
        """
    )
    dst_conn.commit()
    dst_conn.close()

    migration._merge_sqlite(src, dst)

    conn = sqlite3.connect(str(dst))
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute("SELECT * FROM component_jobs WHERE id=7").fetchone()
    finally:
        conn.close()
    assert row["component"] == "jetty"
    assert row["status"] == "completed"
    assert row["created_at"] == "2024-01-01"
    assert row["updated_at"] == "2024-02-02"
    assert row["mode"] == "natural_language"
    assert row["input_text"] == "find jetty"
    assert row["auto_summary"] is None
    assert row["target_url"] is None


def test_merge_sqlite_fills_notnull_column_missing_on_source(tmp_path: Path) -> None:
    src = tmp_path / "src.db"
    dst = tmp_path / "dst.db"
    _make_db(src, value="from-src")
    conn = sqlite3.connect(str(dst))
    try:
        conn.execute(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, v TEXT, flag INTEGER NOT NULL)"
        )
        conn.execute("INSERT INTO items (id, v, flag) VALUES (1, 'local', 1)")
        conn.commit()
    finally:
        conn.close()

    migration._merge_sqlite(src, dst)

    conn = sqlite3.connect(str(dst))
    try:
        row = conn.execute("SELECT v, flag FROM items WHERE id=1").fetchone()
    finally:
        conn.close()
    assert row == ("from-src", 0)


def test_merge_sqlite_keeps_source_only_column(tmp_path: Path) -> None:
    src = tmp_path / "src.db"
    dst = tmp_path / "dst.db"
    conn = sqlite3.connect(str(src))
    try:
        conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, v TEXT, note TEXT)")
        conn.execute("INSERT INTO items (id, v, note) VALUES (1, 'from-src', 'keep-me')")
        conn.commit()
    finally:
        conn.close()
    _make_db(dst, value="local")

    migration._merge_sqlite(src, dst)

    conn = sqlite3.connect(str(dst))
    try:
        cols = [row[1] for row in conn.execute("PRAGMA table_info(items)")]
        row = conn.execute("SELECT v, note FROM items WHERE id=1").fetchone()
    finally:
        conn.close()
    assert "note" in cols
    assert row == ("from-src", "keep-me")


def test_merge_sqlite_raises_sequence_above_imported_ids(tmp_path: Path) -> None:
    src = tmp_path / "src.db"
    dst = tmp_path / "dst.db"
    for path, row_id, value in ((src, 5, "src"), (dst, 1, "dst")):
        conn = sqlite3.connect(str(path))
        try:
            conn.execute(
                "CREATE TABLE items (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT)"
            )
            conn.execute("INSERT INTO items (id, v) VALUES (?, ?)", (row_id, value))
            conn.commit()
        finally:
            conn.close()

    migration._merge_sqlite(src, dst)

    conn = sqlite3.connect(str(dst))
    try:
        conn.execute("INSERT INTO items (v) VALUES ('new')")
        new_id = conn.execute("SELECT id FROM items WHERE v='new'").fetchone()[0]
        conn.commit()
    finally:
        conn.close()
    assert new_id == 6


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
