from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..models import Vulnerability, get_db
from ..schemas import AutoStatusOut
from ..services.live_log import live_log
from ..services.pipeline import pipeline_manager

router = APIRouter(prefix="/api/auto", tags=["auto"])


@router.get("", response_model=AutoStatusOut)
def get_auto_status():
    summary = pipeline_manager.get_auto_summary()
    running = pipeline_manager.is_auto_running()
    stopping = pipeline_manager.is_auto_stopping()
    if summary is not None:
        summary = {**summary, "running": running, "stopping": stopping}
    return AutoStatusOut(running=running, stopping=stopping, summary=summary)


@router.post("/start", response_model=AutoStatusOut)
def start_auto(db: Session = Depends(get_db)):
    """对全局漏洞列表启动自动模式（严重度优先，其次 CVE 新鲜度；运行中新增漏洞也会纳入）。"""
    if pipeline_manager.is_auto_running():
        raise HTTPException(409, "全局自动模式已在运行")
    pending = (
        db.query(Vulnerability)
        .filter(Vulnerability.status != "completed")
        .count()
    )
    if pending == 0:
        raise HTTPException(400, "没有待处理漏洞（全部已 completed）")
    live_log.append_auto("手动启动全局自动模式", source="system")
    if not pipeline_manager.start_auto_pipeline():
        raise HTTPException(409, "全局自动模式已在运行")
    return get_auto_status()


@router.post("/stop", response_model=AutoStatusOut)
def stop_auto():
    if not pipeline_manager.is_auto_running() and not pipeline_manager.is_auto_stopping():
        raise HTTPException(409, "自动模式未在运行")
    pipeline_manager.stop_auto_pipeline()
    return get_auto_status()


@router.get("/events")
def get_auto_events(offset: int = 0):
    events, new_offset = live_log.read_auto_events_from(offset)
    return {"offset": new_offset, "events": events}


@router.get("/log")
def get_auto_log(offset: int = 0):
    text, new_offset = live_log.read_auto_from(offset)
    return {"offset": new_offset, "text": text}
