"""Benchmark 跑分上下文：独立开关 / Memory 根 / 容器名前缀，不改全局 AppSettings。"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator


@dataclass(frozen=True)
class BenchmarkOverlay:
    run_id: str
    docker_memory_enabled: bool
    poc_memory_enabled: bool
    reviewer_enabled: bool
    poc_observer_enabled: bool
    memory_root: Path
    naming_prefix: str  # e.g. autopoc-bm12ab34cd
    # 产物根目录：data/benchmark/runs/{run_id}/workspace（与 data/jobs 隔离）
    workspace_root: Path


_overlay: ContextVar[BenchmarkOverlay | None] = ContextVar(
    "benchmark_overlay", default=None
)


def get_overlay() -> BenchmarkOverlay | None:
    return _overlay.get()


@contextmanager
def use_overlay(overlay: BenchmarkOverlay) -> Iterator[BenchmarkOverlay]:
    token = _overlay.set(overlay)
    try:
        yield overlay
    finally:
        _overlay.reset(token)


def effective_docker_memory_enabled(db_value: bool | None) -> bool:
    o = get_overlay()
    if o is not None:
        return bool(o.docker_memory_enabled)
    return True if db_value is None else bool(db_value)


def effective_poc_memory_enabled(db_value: bool | None) -> bool:
    o = get_overlay()
    if o is not None:
        return bool(o.poc_memory_enabled)
    return True if db_value is None else bool(db_value)


def effective_reviewer_enabled(db_value: bool | None) -> bool:
    o = get_overlay()
    if o is not None:
        return bool(o.reviewer_enabled)
    return True if db_value is None else bool(db_value)


def effective_poc_observer_enabled(db_value: bool | None) -> bool:
    o = get_overlay()
    if o is not None:
        return bool(o.poc_observer_enabled)
    return True if db_value is None else bool(db_value)
