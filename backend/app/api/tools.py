"""Tools catalog API：人工 tools/ + AI data/tools/{tool_name}/。"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from ..config import ROOT_DIR
from ..schemas import ToolCatalogItem, ToolsCatalogOut
from ..services import ai_tools, paths

router = APIRouter(prefix="/api/tools", tags=["tools"])


@router.get("", response_model=ToolsCatalogOut)
def list_tools():
    items = [ToolCatalogItem.model_validate(t) for t in ai_tools.list_all_tools()]
    return ToolsCatalogOut(
        tools=items,
        ai_tools_root=str(paths.ai_tools_dir()),
        manual_tools_root=str(ROOT_DIR / "tools"),
    )


@router.post("/{tool_name}/invoke")
def invoke_count(tool_name: str):
    """供包装入口或调试：对 AI tool 调用次数 +1。"""
    try:
        count = ai_tools.record_invoke(tool_name)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"name": ai_tools.normalize_tool_name(tool_name), "invoke_count": count}
