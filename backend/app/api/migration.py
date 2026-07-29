"""跨机器迁移 API — 导出 / 导入整个 data/ 目录（DB + 产物文件）。

导出：打包 data/app.db + data/jobs/ → tar.gz 流式下载
导入：上传 tar.gz → 解压合并（DB 用 SQLite ATTACH 合并，文件直接覆盖）→ 重置运行态
"""

import io
import shutil
import sqlite3
import tarfile
import tempfile
from pathlib import Path
from typing import Generator

from fastapi import APIRouter, HTTPException, UploadFile
from fastapi.responses import StreamingResponse

from ..config import DATA_DIR, DB_PATH, JOBS_DIR

router = APIRouter(prefix="/api/migration", tags=["migration"])

# 打包时包含的路径（相对 DATA_DIR）
_EXPORT_INCLUDE = ["app.db", "jobs", "auto"]


# ── 导出 ──────────────────────────────────────────────────────────────────────

def _iter_tar(buf: io.BytesIO) -> Generator[bytes, None, None]:
    chunk = 65536
    buf.seek(0)
    while True:
        data = buf.read(chunk)
        if not data:
            break
        yield data


@router.get("/export")
def export_data():
    """将 data/app.db + data/jobs/ + data/auto/ 打包为 tar.gz 下载。"""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for rel in _EXPORT_INCLUDE:
            path = DATA_DIR / rel
            if path.exists():
                tar.add(str(path), arcname=rel)
    buf.seek(0)

    return StreamingResponse(
        _iter_tar(buf),
        media_type="application/gzip",
        headers={"Content-Disposition": "attachment; filename=autopoc-export.tar.gz"},
    )


# ── 导入 ──────────────────────────────────────────────────────────────────────

_RUNNING_JOB_STATUSES = {"discovering", "processing", "pending"}
_RUNNING_VULN_STATUSES = {"queued", "docker_building", "poc_running"}


def _reset_running_states(db_path: Path) -> None:
    """将导入数据库中的"运行中"状态重置为 failed，避免幽灵任务。"""
    conn = sqlite3.connect(str(db_path))
    try:
        cur = conn.cursor()
        placeholders_job = ",".join("?" * len(_RUNNING_JOB_STATUSES))
        cur.execute(
            f"UPDATE component_jobs SET status='failed', error='数据迁移导入，任务已重置' "
            f"WHERE status IN ({placeholders_job})",
            list(_RUNNING_JOB_STATUSES),
        )
        placeholders_vuln = ",".join("?" * len(_RUNNING_VULN_STATUSES))
        cur.execute(
            f"UPDATE vulnerabilities SET status='failed', error='数据迁移导入，阶段已重置' "
            f"WHERE status IN ({placeholders_vuln})",
            list(_RUNNING_VULN_STATUSES),
        )
        cur.execute(
            "UPDATE phase_runs SET status='interrupted', error='数据迁移导入' "
            "WHERE status='running'"
        )
        conn.commit()
    finally:
        conn.close()


def _merge_sqlite(src: Path, dst: Path) -> None:
    """将 src 数据库中的数据合并（upsert）到 dst。
    策略：对每张表按主键 INSERT OR REPLACE。
    """
    if not dst.exists():
        shutil.copy2(str(src), str(dst))
        return

    conn = sqlite3.connect(str(dst))
    try:
        conn.execute(f"ATTACH DATABASE '{src}' AS src")
        cur = conn.cursor()
        # 获取所有用户表
        tables = [
            r[0]
            for r in cur.execute(
                "SELECT name FROM src.sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        ]
        for table in tables:
            try:
                cur.execute(f"INSERT OR REPLACE INTO main.{table} SELECT * FROM src.{table}")
            except sqlite3.OperationalError:
                # 目标表可能还没有该表（旧版本），跳过
                pass
        conn.commit()
    finally:
        conn.execute("DETACH DATABASE src")
        conn.close()


def _do_import(upload_bytes: bytes, merge: bool) -> dict:
    """解压 tar.gz，合并 DB，覆盖文件，返回统计。"""
    with tempfile.TemporaryDirectory(prefix="autopoc_import_") as tmp_str:
        tmp = Path(tmp_str)

        # 解压到临时目录
        buf = io.BytesIO(upload_bytes)
        try:
            with tarfile.open(fileobj=buf, mode="r:gz") as tar:
                # 安全过滤：禁止绝对路径 / 路径穿越
                members = []
                for m in tar.getmembers():
                    if m.name.startswith("/") or ".." in m.name:
                        continue
                    members.append(m)
                tar.extractall(path=tmp, members=members)
        except tarfile.TarError as e:
            raise HTTPException(400, f"解压失败：{e}") from e

        stats = {"db_merged": False, "jobs_copied": 0, "auto_copied": False}

        # 合并 / 替换数据库
        src_db = tmp / "app.db"
        if src_db.exists():
            _reset_running_states(src_db)
            if merge:
                _merge_sqlite(src_db, DB_PATH)
            else:
                shutil.copy2(str(src_db), str(DB_PATH))
            stats["db_merged"] = True

        # 复制 jobs/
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
                    # merge 模式：逐文件覆盖
                    for src_file in job_dir.rglob("*"):
                        rel = src_file.relative_to(job_dir)
                        dst_file = dst_job / rel
                        if src_file.is_dir():
                            dst_file.mkdir(parents=True, exist_ok=True)
                        else:
                            dst_file.parent.mkdir(parents=True, exist_ok=True)
                            shutil.copy2(str(src_file), str(dst_file))
                stats["jobs_copied"] += 1

        # 复制 auto/
        src_auto = tmp / "auto"
        if src_auto.exists():
            dst_auto = DATA_DIR / "auto"
            dst_auto.mkdir(parents=True, exist_ok=True)
            for f in src_auto.iterdir():
                shutil.copy2(str(f), str(dst_auto / f.name))
            stats["auto_copied"] = True

    return stats


@router.post("/import")
async def import_data(
    file: UploadFile,
    merge: bool = True,
):
    """上传 tar.gz 并导入。merge=true（默认）合并数据；merge=false 覆盖替换。"""
    if not file.filename or not file.filename.endswith((".tar.gz", ".tgz")):
        raise HTTPException(400, "请上传 .tar.gz 格式的导出文件")

    content = await file.read()
    if len(content) == 0:
        raise HTTPException(400, "文件为空")

    try:
        stats = _do_import(content, merge=merge)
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
        "message": "导入成功，请刷新页面",
    }
