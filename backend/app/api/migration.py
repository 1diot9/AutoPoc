"""跨机器迁移 API — 导出 / 导入整个 data/ 目录（DB + 产物文件）。

导出：打包 data/app.db + data/jobs/ + data/memory/ → tar.gz 流式下载
导入：上传 tar.gz → 解压合并（DB 用 SQLite ATTACH 合并，文件直接覆盖）→ 重置运行态
定时备份：后台 asyncio 任务，按设定间隔将导出包写入本地目录并保留最近 N 份。
"""

import asyncio
import io
import shutil
import sqlite3
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Generator

from fastapi import APIRouter, HTTPException, UploadFile
from fastapi.responses import StreamingResponse

from ..config import DATA_DIR, DB_PATH, JOBS_DIR
from ..schemas import BackupFileOut, BackupStatusOut

router = APIRouter(prefix="/api/migration", tags=["migration"])

# 打包时包含的路径（相对 DATA_DIR）。app.db 单独用 SQLite Backup API 快照，
# 避免热拷贝活库漏掉 -wal/-shm 或把未 checkpoint 的库打进包。
_EXPORT_INCLUDE = ["app.db", "jobs", "auto", "memory"]
_SQLITE_TIMEOUT_SEC = 60.0
_ATTACHED_SCHEMA = "incoming"


# ══════════════════════════════════════════════════════════════════════════════
# 内部：SQLite 锁 / 快照
# ══════════════════════════════════════════════════════════════════════════════

def _sqlite_connect(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path), timeout=_SQLITE_TIMEOUT_SEC)
    conn.execute(f"PRAGMA busy_timeout={int(_SQLITE_TIMEOUT_SEC * 1000)}")
    return conn


def _is_live_app_db(path: Path) -> bool:
    """是否为本进程正在使用的 data/app.db（测试里 monkeypatch 的临时库不算）。"""
    from .. import config

    try:
        return path.resolve() == config.DB_PATH.resolve()
    except OSError:
        return False


def _release_app_db_connections() -> None:
    """丢掉 SQLAlchemy 连接池里占着 app.db 文件锁的连接。"""
    try:
        from ..models import engine

        engine.dispose()
    except Exception:  # noqa: BLE001
        pass


def _checkpoint_and_release(path: Path) -> None:
    """把 WAL 刷回主文件并切回 DELETE journal，避免随后 ATTACH 报 database is locked。"""
    conn = _sqlite_connect(path)
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.execute("PRAGMA journal_mode=DELETE")
        conn.commit()
    finally:
        conn.close()


def _snapshot_sqlite(src: Path, dest: Path) -> None:
    """用 Backup API 导出一致快照，源库可仍被本进程打开。"""
    dest.parent.mkdir(parents=True, exist_ok=True)
    src_conn = _sqlite_connect(src)
    try:
        dst_conn = _sqlite_connect(dest)
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
    finally:
        src_conn.close()


def _replace_sqlite_file(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(dst.name + ".importing")
    shutil.copy2(str(src), str(tmp))
    tmp.replace(dst)


# ══════════════════════════════════════════════════════════════════════════════
# 内部：打包核心（可复用）
# ══════════════════════════════════════════════════════════════════════════════

def _build_tar_bytes() -> bytes:
    """将 data/ 关键目录打成 tar.gz 返回 bytes。"""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        db_path = DATA_DIR / "app.db"
        if db_path.exists():
            with tempfile.TemporaryDirectory(prefix="autopoc_export_db_") as snap_dir:
                snap = Path(snap_dir) / "app.db"
                _snapshot_sqlite(db_path, snap)
                tar.add(str(snap), arcname="app.db")
        for rel in _EXPORT_INCLUDE:
            if rel == "app.db":
                continue
            path = DATA_DIR / rel
            if path.exists():
                tar.add(str(path), arcname=rel)
    return buf.getvalue()


def _iter_tar(buf: io.BytesIO) -> Generator[bytes, None, None]:
    chunk = 65536
    buf.seek(0)
    while True:
        data = buf.read(chunk)
        if not data:
            break
        yield data


# ══════════════════════════════════════════════════════════════════════════════
# 导出 API
# ══════════════════════════════════════════════════════════════════════════════

@router.get("/export")
def export_data():
    """将 data/app.db + data/jobs/ + data/auto/ + data/memory/ 打包为 tar.gz 下载。"""
    raw = _build_tar_bytes()
    buf = io.BytesIO(raw)
    return StreamingResponse(
        _iter_tar(buf),
        media_type="application/gzip",
        headers={"Content-Disposition": "attachment; filename=autopoc-export.tar.gz"},
    )


# ══════════════════════════════════════════════════════════════════════════════
# 导入 API
# ══════════════════════════════════════════════════════════════════════════════

_RUNNING_JOB_STATUSES = {"discovering", "processing", "pending"}
_RUNNING_VULN_STATUSES = {"queued", "docker_building", "poc_running"}


def _reset_running_states(db_path: Path) -> None:
    conn = _sqlite_connect(db_path)
    try:
        cur = conn.cursor()
        placeholders_job = ",".join("?" * len(_RUNNING_JOB_STATUSES))
        statements: list[tuple[str, list[str]]] = [
            (
                f"UPDATE component_jobs SET status='failed', error='数据迁移导入，任务已重置' "
                f"WHERE status IN ({placeholders_job})",
                list(_RUNNING_JOB_STATUSES),
            ),
            (
                f"UPDATE vulnerabilities SET status='failed', error='数据迁移导入，阶段已重置' "
                f"WHERE status IN ({','.join('?' * len(_RUNNING_VULN_STATUSES))})",
                list(_RUNNING_VULN_STATUSES),
            ),
            (
                "UPDATE phase_runs SET status='interrupted', error='数据迁移导入' "
                "WHERE status='running'",
                [],
            ),
        ]
        for sql, params in statements:
            try:
                cur.execute(sql, params)
            except sqlite3.OperationalError:
                pass
        conn.commit()
        cur.close()
    finally:
        conn.close()


def _merge_sqlite(src: Path, dst: Path) -> None:
    if not dst.exists():
        _replace_sqlite_file(src, dst)
        return
    _checkpoint_and_release(src)
    if _is_live_app_db(dst):
        _release_app_db_connections()
    conn = _sqlite_connect(dst)
    try:
        conn.execute(f"ATTACH DATABASE ? AS {_ATTACHED_SCHEMA}", (str(src),))
        cur = conn.cursor()
        tables = [
            r[0]
            for r in cur.execute(
                f"SELECT name FROM {_ATTACHED_SCHEMA}.sqlite_master "
                "WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        ]
        for table in tables:
            if not str(table).isidentifier():
                continue
            try:
                cur.execute(
                    f"INSERT OR REPLACE INTO main.{table} "
                    f"SELECT * FROM {_ATTACHED_SCHEMA}.{table}"
                )
            except sqlite3.OperationalError:
                pass
        conn.commit()
        cur.close()
    finally:
        try:
            conn.execute(f"DETACH DATABASE {_ATTACHED_SCHEMA}")
        except sqlite3.Error:
            pass
        conn.close()


def _install_sqlite(src: Path, dst: Path, *, merge: bool) -> None:
    """把导入包里的 DB 写入目标库。先 checkpoint 源库，再合并或覆盖；不要在 ATTACH 前写源库。"""
    _checkpoint_and_release(src)
    live = _is_live_app_db(dst)
    if live:
        _release_app_db_connections()
    if merge and dst.exists():
        _merge_sqlite(src, dst)
    else:
        _replace_sqlite_file(src, dst)
    if live:
        _release_app_db_connections()


def _do_import(upload_bytes: bytes, merge: bool) -> dict:
    with tempfile.TemporaryDirectory(prefix="autopoc_import_") as tmp_str:
        tmp = Path(tmp_str)
        buf = io.BytesIO(upload_bytes)
        try:
            with tarfile.open(fileobj=buf, mode="r:gz") as tar:
                members = []
                for m in tar.getmembers():
                    if m.name.startswith("/") or ".." in m.name:
                        continue
                    members.append(m)
                tar.extractall(path=tmp, members=members)
        except tarfile.TarError as e:
            raise HTTPException(400, f"解压失败：{e}") from e

        stats = {
            "db_merged": False,
            "jobs_copied": 0,
            "auto_copied": False,
            "memory_copied": False,
        }

        src_db = tmp / "app.db"
        if src_db.exists():
            # 先把源库 checkpoint 再 ATTACH；运行态重置写目标库，避免 ATTACH 前写源库导致
            # "database src is locked"。任务停了不够：本进程 SQLAlchemy 仍占着 app.db。
            _install_sqlite(src_db, DB_PATH, merge=merge)
            _reset_running_states(DB_PATH)
            stats["db_merged"] = True

        src_jobs = tmp / "jobs"
        if src_jobs.exists():
            JOBS_DIR.mkdir(parents=True, exist_ok=True)
            for job_dir in src_jobs.iterdir():
                dst_job = JOBS_DIR / job_dir.name
                if dst_job.exists() and not merge:
                    shutil.rmtree(str(dst_job))
                if not dst_job.exists():
                    shutil.copytree(str(job_dir), str(dst_job))
                else:
                    for src_file in job_dir.rglob("*"):
                        rel = src_file.relative_to(job_dir)
                        dst_file = dst_job / rel
                        if src_file.is_dir():
                            dst_file.mkdir(parents=True, exist_ok=True)
                        else:
                            dst_file.parent.mkdir(parents=True, exist_ok=True)
                            shutil.copy2(str(src_file), str(dst_file))
                stats["jobs_copied"] += 1

        src_auto = tmp / "auto"
        if src_auto.exists():
            dst_auto = DATA_DIR / "auto"
            dst_auto.mkdir(parents=True, exist_ok=True)
            for f in src_auto.iterdir():
                shutil.copy2(str(f), str(dst_auto / f.name))
            stats["auto_copied"] = True

        src_memory = tmp / "memory"
        if src_memory.exists():
            dst_memory = DATA_DIR / "memory"
            if dst_memory.exists() and not merge:
                shutil.rmtree(str(dst_memory))
            shutil.copytree(str(src_memory), str(dst_memory), dirs_exist_ok=True)
            stats["memory_copied"] = True

    return stats


@router.post("/import")
async def import_data(file: UploadFile, merge: bool = True):
    """上传 tar.gz 并导入。merge=true（默认）合并数据；merge=false 覆盖替换。"""
    if not file.filename or not file.filename.endswith((".tar.gz", ".tgz")):
        raise HTTPException(400, "请上传 .tar.gz 格式的导出文件")
    content = await file.read()
    if len(content) == 0:
        raise HTTPException(400, "文件为空")
    try:
        stats = await asyncio.to_thread(_do_import, content, merge)
    except HTTPException:
        raise
    except Exception as e:  # noqa: BLE001
        raise HTTPException(500, f"导入失败：{e}") from e
    return {
        "ok": True,
        "merge_mode": merge,
        "db_merged": stats["db_merged"],
        "jobs_copied": stats["jobs_copied"],
        "auto_copied": stats["auto_copied"],
        "memory_copied": stats["memory_copied"],
        "message": "导入成功，请刷新页面",
    }


# ══════════════════════════════════════════════════════════════════════════════
# 定时备份调度器
# ══════════════════════════════════════════════════════════════════════════════

class _BackupScheduler:
    """后台 asyncio 任务：按 interval_hours 周期写 tar.gz 到 backup_dir。"""

    def __init__(self) -> None:
        self._task: asyncio.Task | None = None
        self._enabled = False
        self._interval_hours = 24
        self._keep = 7
        self._backup_dir = Path("")
        self._next_run_at: datetime | None = None
        self._last_backup_at: datetime | None = None
        self._last_backup_file: str | None = None
        self._last_error: str | None = None

    # ── 外部控制 ─────────────────────────────────────────────────────────────

    def configure(
        self,
        enabled: bool,
        interval_hours: int,
        keep: int,
        backup_dir: str,
    ) -> None:
        """更新配置，并按需重启后台任务。"""
        self._enabled = enabled
        self._interval_hours = max(1, interval_hours)
        self._keep = max(1, keep)
        self._backup_dir = Path(backup_dir) if backup_dir else DATA_DIR / "backups"

        self._stop_task()
        if self._enabled:
            self._start_task()

    def stop(self) -> None:
        self._stop_task()

    # ── 状态查询 ─────────────────────────────────────────────────────────────

    def status(self) -> BackupStatusOut:
        files = self._list_files()
        return BackupStatusOut(
            enabled=self._enabled,
            interval_hours=self._interval_hours,
            keep=self._keep,
            backup_dir=str(self._backup_dir),
            next_run_at=self._next_run_at.isoformat() if self._next_run_at else None,
            last_backup_at=self._last_backup_at.isoformat() if self._last_backup_at else None,
            last_backup_file=self._last_backup_file,
            last_error=self._last_error,
            files=files,
        )

    def _list_files(self) -> list[BackupFileOut]:
        d = self._backup_dir
        if not d.exists():
            return []
        result = []
        for f in sorted(d.glob("autopoc-backup-*.tar.gz"), reverse=True):
            stat = f.stat()
            result.append(
                BackupFileOut(
                    filename=f.name,
                    size_mb=round(stat.st_size / (1024 * 1024), 2),
                    created_at=datetime.fromtimestamp(
                        stat.st_mtime, tz=timezone.utc
                    ).isoformat(),
                )
            )
        return result

    # ── 备份执行 ─────────────────────────────────────────────────────────────

    def run_now(self) -> str:
        """立即执行一次备份（同步，供 API 手动触发调用）。"""
        return self._do_backup()

    def _do_backup(self) -> str:
        """打包并写文件，清理旧备份，返回新文件名。"""
        self._backup_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        filename = f"autopoc-backup-{ts}.tar.gz"
        dest = self._backup_dir / filename
        raw = _build_tar_bytes()
        dest.write_bytes(raw)
        self._last_backup_at = datetime.now(timezone.utc)
        self._last_backup_file = filename
        self._last_error = None
        # 清理超出保留数量的旧备份
        all_files = sorted(
            self._backup_dir.glob("autopoc-backup-*.tar.gz"),
            key=lambda f: f.stat().st_mtime,
        )
        while len(all_files) > self._keep:
            all_files.pop(0).unlink(missing_ok=True)
        return filename

    # ── asyncio 任务 ─────────────────────────────────────────────────────────

    def _start_task(self) -> None:
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            return
        if loop.is_running():
            self._task = loop.create_task(self._loop())

    def _stop_task(self) -> None:
        if self._task and not self._task.done():
            self._task.cancel()
        self._task = None
        self._next_run_at = None

    async def _loop(self) -> None:
        interval = self._interval_hours * 3600
        while True:
            self._next_run_at = datetime.fromtimestamp(
                asyncio.get_event_loop().time() + interval + __import__("time").time()
                - asyncio.get_event_loop().time(),
                tz=timezone.utc,
            )
            await asyncio.sleep(interval)
            try:
                await asyncio.to_thread(self._do_backup)
            except Exception as e:  # noqa: BLE001
                self._last_error = str(e)


backup_scheduler = _BackupScheduler()


# ══════════════════════════════════════════════════════════════════════════════
# 备份 API
# ══════════════════════════════════════════════════════════════════════════════

@router.get("/backup/status", response_model=BackupStatusOut)
def backup_status():
    """查询定时备份状态和本地备份文件列表。"""
    return backup_scheduler.status()


@router.post("/backup/run", response_model=dict)
def backup_run_now():
    """立即执行一次备份（不受调度器开关影响）。"""
    backup_dir = backup_scheduler._backup_dir
    if not str(backup_dir):
        backup_scheduler._backup_dir = DATA_DIR / "backups"
    try:
        filename = backup_scheduler.run_now()
    except Exception as e:  # noqa: BLE001
        raise HTTPException(500, f"备份失败：{e}") from e
    return {"ok": True, "filename": filename, "message": f"备份已写入 {filename}"}


@router.get("/backup/download/{filename}")
def backup_download(filename: str):
    """下载指定备份文件（安全：只允许 autopoc-backup-*.tar.gz 格式）。"""
    if not filename.startswith("autopoc-backup-") or not filename.endswith(".tar.gz"):
        raise HTTPException(400, "非法文件名")
    path = backup_scheduler._backup_dir / filename
    if not path.exists():
        raise HTTPException(404, "备份文件不存在")

    def _iter():
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                yield chunk

    return StreamingResponse(
        _iter(),
        media_type="application/gzip",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@router.delete("/backup/{filename}")
def backup_delete(filename: str):
    """删除指定备份文件。"""
    if not filename.startswith("autopoc-backup-") or not filename.endswith(".tar.gz"):
        raise HTTPException(400, "非法文件名")
    path = backup_scheduler._backup_dir / filename
    if not path.exists():
        raise HTTPException(404, "备份文件不存在")
    path.unlink()
    return {"ok": True}
