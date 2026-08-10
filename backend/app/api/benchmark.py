"""Benchmark 跑分 API：预设套件、开关队列、隔离跑分。"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ..models import get_db
from ..schemas import (
    BenchmarkQueueItemIn,
    BenchmarkQueueOut,
    BenchmarkQueueRunIn,
    BenchmarkStartIn,
    BenchmarkStatusOut,
    BenchmarkSuiteIn,
    BenchmarkSuiteOut,
    BenchmarkSuiteUpdate,
    BenchmarkSwitches,
    BenchmarkValidateOut,
)
from ..services import benchmark_store as store
from ..services.live_log import live_log
from ..services.pipeline import pipeline_manager
from ..services.pipeline.benchmark import benchmark_runner

router = APIRouter(prefix="/api/benchmark", tags=["benchmark"])


def _suite_out(data: dict, messages: list[str] | None = None) -> BenchmarkSuiteOut:
    return BenchmarkSuiteOut(
        id=str(data.get("id") or ""),
        name=str(data.get("name") or ""),
        type=str(data.get("type") or ""),
        vuln_ids=[int(x) for x in (data.get("vuln_ids") or [])],
        notes=data.get("notes"),
        created_at=data.get("created_at"),
        updated_at=data.get("updated_at"),
        messages=list(messages or []),
    )


@router.get("/suites", response_model=list[BenchmarkSuiteOut])
def list_suites():
    return [_suite_out(s) for s in store.list_suites()]


@router.post("/suites", response_model=BenchmarkSuiteOut)
def create_suite(body: BenchmarkSuiteIn, db: Session = Depends(get_db)):
    ok, msgs, _groups = store.validate_suite_selection(
        db, suite_type=None, vuln_ids=body.vuln_ids
    )
    if not ok:
        raise HTTPException(400, "；".join(msgs) or "套件选题不合法")
    payload = store.save_suite(
        {
            "name": body.name.strip() or "未命名套件",
            "type": "custom",
            "vuln_ids": list(body.vuln_ids),
            "notes": body.notes,
        }
    )
    return _suite_out(payload, msgs)


@router.get("/suites/{suite_id}", response_model=BenchmarkSuiteOut)
def get_suite(suite_id: str):
    data = store.get_suite(suite_id)
    if not data:
        raise HTTPException(404, "套件不存在")
    return _suite_out(data)


@router.patch("/suites/{suite_id}", response_model=BenchmarkSuiteOut)
def update_suite(
    suite_id: str, body: BenchmarkSuiteUpdate, db: Session = Depends(get_db)
):
    data = store.get_suite(suite_id)
    if not data:
        raise HTTPException(404, "套件不存在")
    if body.name is not None:
        data["name"] = body.name.strip() or data.get("name")
    if body.vuln_ids is not None:
        data["vuln_ids"] = list(body.vuln_ids)
    if body.notes is not None:
        data["notes"] = body.notes
    data["type"] = "custom"
    ok, msgs, _groups = store.validate_suite_selection(
        db,
        suite_type=None,
        vuln_ids=[int(x) for x in (data.get("vuln_ids") or [])],
    )
    if not ok:
        raise HTTPException(400, "；".join(msgs) or "套件选题不合法")
    payload = store.save_suite(data)
    return _suite_out(payload, msgs)


@router.delete("/suites/{suite_id}")
def delete_suite(suite_id: str):
    if not store.delete_suite(suite_id):
        raise HTTPException(404, "套件不存在")
    return {"ok": True}


@router.post("/validate", response_model=BenchmarkValidateOut)
def validate_selection(body: BenchmarkSuiteIn, db: Session = Depends(get_db)):
    ok, msgs, groups = store.validate_suite_selection(
        db, suite_type=None, vuln_ids=body.vuln_ids
    )
    return BenchmarkValidateOut(ok=ok, messages=msgs, groups=groups)


@router.get("/queue", response_model=BenchmarkQueueOut)
def get_queue():
    items = store.load_queue()
    return BenchmarkQueueOut(
        items=[
            BenchmarkQueueItemIn(
                id=i.get("id"),
                suite_id=str(i.get("suite_id") or ""),
                label=i.get("label"),
                switches=BenchmarkSwitches(**store.normalize_switches(i.get("switches"))),
            )
            for i in items
        ]
    )


@router.put("/queue", response_model=BenchmarkQueueOut)
def put_queue(body: BenchmarkQueueOut):
    saved = store.save_queue(
        [
            {
                "id": it.id,
                "suite_id": it.suite_id,
                "label": it.label,
                "switches": it.switches.model_dump(),
            }
            for it in body.items
        ]
    )
    return BenchmarkQueueOut(
        items=[
            BenchmarkQueueItemIn(
                id=i.get("id"),
                suite_id=str(i.get("suite_id") or ""),
                label=i.get("label"),
                switches=BenchmarkSwitches(**store.normalize_switches(i.get("switches"))),
            )
            for i in saved
        ]
    )


def _ensure_can_start() -> None:
    if pipeline_manager.is_auto_running():
        raise HTTPException(409, "全局自动模式运行中，请先停止后再跑分")
    if benchmark_runner.is_running():
        raise HTTPException(409, "Benchmark 已在运行")


@router.post("/start", response_model=BenchmarkStatusOut)
def start_once(body: BenchmarkStartIn, db: Session = Depends(get_db)):
    _ensure_can_start()
    suite = store.get_suite(body.suite_id)
    if not suite:
        raise HTTPException(404, "套件不存在")
    ok, msgs, _ = store.validate_suite_selection(
        db,
        suite_type=None,
        vuln_ids=[int(x) for x in (suite.get("vuln_ids") or [])],
    )
    if not ok:
        raise HTTPException(400, "；".join(msgs) or "套件选题不合法")
    if not benchmark_runner.start_once(
        suite_id=body.suite_id,
        switches=body.switches.model_dump(),
        label=body.label,
        start_auto_after=bool(body.start_auto_after),
    ):
        raise HTTPException(409, "无法启动跑分")
    return BenchmarkStatusOut(**benchmark_runner.status())


@router.post("/queue/run", response_model=BenchmarkStatusOut)
def run_queue(body: BenchmarkQueueRunIn = BenchmarkQueueRunIn()):
    _ensure_can_start()
    items = store.load_queue()
    if not items:
        raise HTTPException(400, "队列为空")
    if body.from_index < 0 or body.from_index >= len(items):
        raise HTTPException(400, "from_index 超出队列范围")
    if not benchmark_runner.start_queue(
        from_index=body.from_index,
        start_auto_after=bool(body.start_auto_after),
    ):
        raise HTTPException(409, "无法启动队列跑分")
    return BenchmarkStatusOut(**benchmark_runner.status())


@router.post("/stop", response_model=BenchmarkStatusOut)
def stop_benchmark():
    if not benchmark_runner.is_running() and not benchmark_runner.is_stopping():
        raise HTTPException(409, "Benchmark 未在运行")
    benchmark_runner.stop()
    return BenchmarkStatusOut(**benchmark_runner.status())


@router.post("/pause", response_model=BenchmarkStatusOut)
def pause_benchmark():
    if not benchmark_runner.is_running():
        raise HTTPException(409, "Benchmark 未在运行")
    if benchmark_runner.is_stopping():
        raise HTTPException(409, "Benchmark 正在停止")
    if not benchmark_runner.pause():
        raise HTTPException(409, "无法暂停")
    return BenchmarkStatusOut(**benchmark_runner.status())


@router.post("/resume", response_model=BenchmarkStatusOut)
def resume_benchmark():
    if not benchmark_runner.is_running():
        raise HTTPException(409, "Benchmark 未在运行")
    if benchmark_runner.is_stopping():
        raise HTTPException(409, "Benchmark 正在停止")
    if not benchmark_runner.resume():
        raise HTTPException(409, "无法继续")
    return BenchmarkStatusOut(**benchmark_runner.status())


@router.get("/status", response_model=BenchmarkStatusOut)
def get_status():
    return BenchmarkStatusOut(**benchmark_runner.status())


@router.get("/events")
def get_events(
    run_id: str | None = Query(None),
    offset: int = Query(0, ge=0),
):
    active = store.load_active() or {}
    rid = run_id or active.get("run_id")
    if not rid:
        return {"offset": offset, "events": [], "run_id": None}
    events, new_offset = live_log.read_benchmark_events_from(str(rid), offset)
    return {"offset": new_offset, "events": events, "run_id": rid}


@router.get("/runs")
def list_runs(limit: int = Query(50, ge=1, le=200)):
    return store.list_runs(limit=limit)


@router.get("/runs/{run_id}")
def get_run(run_id: str):
    data = store.get_run(run_id)
    if not data:
        raise HTTPException(404, "跑分记录不存在")
    return data
