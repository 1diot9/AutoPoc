"""知识库（kb/）导入与仓库同步 API。"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, UploadFile
from sqlalchemy.orm import Session

from ..models import get_db
from ..schemas import KbImportResultOut
from ..services import kb_pack

router = APIRouter(prefix="/api/kb", tags=["kb"])


@router.post("/import", response_model=KbImportResultOut)
async def import_kb_zip(file: UploadFile, replace: bool = False, db: Session = Depends(get_db)):
    """上传 kb 布局 zip（含 kb/{slug}/ 或直接 {slug}/）并合并导入。"""
    name = (file.filename or "").lower()
    if not name.endswith(".zip"):
        raise HTTPException(400, "请上传 .zip 格式的知识库包")
    content = await file.read()
    if not content:
        raise HTTPException(400, "文件为空")
    try:
        stats = kb_pack.import_kb_zip(content, db, replace=replace)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(500, f"导入失败：{e}") from e
    return KbImportResultOut(
        ok=stats.failed == 0 or stats.imported > 0,
        replace=replace,
        **stats.as_dict(),
        message=_summary_message(stats, source="zip"),
    )


@router.post("/sync-repo", response_model=KbImportResultOut)
def sync_repo_kb(replace: bool = False, db: Session = Depends(get_db)):
    """扫描仓库根目录 kb/，按 identifier 补缺导入。"""
    try:
        stats = kb_pack.sync_repo_kb(db, replace=replace)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(500, f"同步失败：{e}") from e
    return KbImportResultOut(
        ok=True,
        replace=replace,
        **stats.as_dict(),
        message=_summary_message(stats, source="repo kb/"),
    )


def _summary_message(stats: kb_pack.KbImportStats, *, source: str) -> str:
    return (
        f"从 {source} 导入完成：新增 {stats.imported}，跳过 {stats.skipped}，失败 {stats.failed}"
    )
