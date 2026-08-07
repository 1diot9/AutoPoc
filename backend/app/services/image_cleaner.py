"""Docker 镜像定期清理服务。

清理范围：
  - 悬空镜像（dangling，``<none>:<none>``）
  - 未被任何容器引用的镜像（unused，对应 ``docker image prune -a``）
  - Docker 构建缓存（builder prune）
  - 可选：先删除已停止的 autopoc 容器，以便 unused 能回收其镜像
  - 可选：清理未被容器引用的本地 Volume（``docker volume prune``）

清理规则由设置控制：
  - ``docker_image_prune_mode``：``off`` / ``dangling`` / ``unused``
  - ``docker_image_prune_interval_hours``：自动清理周期（小时）
  - ``docker_image_prune_build_cache``：是否清理构建缓存
  - ``docker_image_prune_remove_stopped``：自动清理时是否先删已停靶场容器
  - ``docker_image_prune_max_gb``：仅清理小于该体积（GB）的镜像；0 = 不限制
  - ``docker_image_prune_volumes``：是否清理未使用的 Volume
"""
from __future__ import annotations

import logging
import threading
import time
from typing import Any

logger = logging.getLogger(__name__)

_VALID_MODES = frozenset({"off", "dangling", "unused"})
_DEFAULT_INTERVAL_HOURS = 24
_MIN_INTERVAL_HOURS = 1
_MAX_INTERVAL_HOURS = 720  # 30 天
_DEFAULT_MAX_GB = 0.0
_MAX_MAX_GB = 500.0
_POLL_SECONDS = 60

_cleaner_thread: threading.Thread | None = None
_stop_event = threading.Event()
_last_run_at: float = 0.0


def normalize_mode(mode: str | None) -> str:
    value = (mode or "off").strip().lower()
    return value if value in _VALID_MODES else "off"


def clamp_interval_hours(hours: int | None) -> int:
    try:
        value = int(hours) if hours is not None else _DEFAULT_INTERVAL_HOURS
    except (TypeError, ValueError):
        value = _DEFAULT_INTERVAL_HOURS
    return max(_MIN_INTERVAL_HOURS, min(_MAX_INTERVAL_HOURS, value))


def clamp_max_gb(max_gb: float | None) -> float:
    """0 = 不限制体积；其余钳到 [0, 500]。"""
    try:
        value = float(max_gb) if max_gb is not None else _DEFAULT_MAX_GB
    except (TypeError, ValueError):
        value = _DEFAULT_MAX_GB
    if value < 0:
        value = 0.0
    return round(min(_MAX_MAX_GB, value), 2)


def max_gb_to_bytes(max_gb: float | None) -> int | None:
    gb = clamp_max_gb(max_gb)
    if gb <= 0:
        return None
    return int(gb * (1024**3))


def _empty_result(
    *,
    mode: str,
    skipped: bool,
    reason: str | None,
    max_gb: float,
    errors: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "mode": mode,
        "skipped": skipped,
        "reason": reason,
        "images_deleted": 0,
        "containers_removed": 0,
        "build_cache_deleted": 0,
        "volumes_deleted": 0,
        "freed_bytes": 0,
        "freed_mb": 0.0,
        "max_gb": max_gb,
        "before": None,
        "after": None,
        "errors": list(errors or []),
    }


def _load_prune_settings() -> dict[str, Any]:
    from ..models import AppSettings, SessionLocal

    with SessionLocal() as db:
        row = db.query(AppSettings).first()
        if not row:
            return {
                "mode": "off",
                "prune_build_cache": True,
                "remove_stopped": False,
                "prune_volumes": False,
                "interval_hours": _DEFAULT_INTERVAL_HOURS,
                "max_gb": _DEFAULT_MAX_GB,
            }
        return {
            "mode": normalize_mode(getattr(row, "docker_image_prune_mode", None)),
            "prune_build_cache": bool(getattr(row, "docker_image_prune_build_cache", True)),
            "remove_stopped": bool(getattr(row, "docker_image_prune_remove_stopped", False)),
            "prune_volumes": bool(getattr(row, "docker_image_prune_volumes", False)),
            "interval_hours": clamp_interval_hours(
                getattr(row, "docker_image_prune_interval_hours", _DEFAULT_INTERVAL_HOURS)
            ),
            "max_gb": clamp_max_gb(getattr(row, "docker_image_prune_max_gb", _DEFAULT_MAX_GB)),
        }


def run_cleanup(
    *,
    mode: str = "unused",
    prune_build_cache: bool = True,
    remove_stopped: bool = False,
    prune_volumes: bool = False,
    max_gb: float | None = None,
) -> dict[str, Any]:
    """执行一次镜像 / Volume 清理，返回统计摘要。"""
    from .docker_service import docker_service

    mode = normalize_mode(mode)
    max_gb = clamp_max_gb(max_gb)
    if mode == "off":
        return _empty_result(mode=mode, skipped=True, reason="mode=off", max_gb=max_gb)

    if not docker_service.ping():
        return _empty_result(
            mode=mode,
            skipped=True,
            reason="docker unavailable",
            max_gb=max_gb,
            errors=["docker unavailable"],
        )

    errors: list[str] = []
    before = docker_service.image_disk_usage()
    containers_removed = 0
    images_deleted = 0
    build_cache_deleted = 0
    volumes_deleted = 0
    freed_bytes = 0

    if remove_stopped:
        try:
            removed = docker_service.remove_stopped_autopoc_containers()
            containers_removed = int(removed.get("removed_count") or 0)
            for err in removed.get("errors") or []:
                errors.append(
                    f"container {err.get('name') or err.get('id')}: {err.get('error')}"
                )
        except Exception as exc:  # noqa: BLE001
            errors.append(f"remove_stopped: {exc}")
            logger.exception("[image_cleaner] 删除已停止容器失败")

    try:
        pruned = docker_service.prune_images(
            dangling_only=(mode == "dangling"),
            max_bytes=max_gb_to_bytes(max_gb),
        )
        images_deleted = int(pruned.get("deleted_count") or 0)
        freed_bytes += int(pruned.get("space_reclaimed") or 0)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"prune_images: {exc}")
        logger.exception("[image_cleaner] 清理镜像失败")

    if prune_build_cache:
        try:
            cache = docker_service.prune_build_cache()
            build_cache_deleted = int(cache.get("deleted_count") or 0)
            freed_bytes += int(cache.get("space_reclaimed") or 0)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"prune_build_cache: {exc}")
            logger.exception("[image_cleaner] 清理构建缓存失败")

    if prune_volumes:
        try:
            vols = docker_service.prune_volumes()
            volumes_deleted = int(vols.get("deleted_count") or 0)
            freed_bytes += int(vols.get("space_reclaimed") or 0)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"prune_volumes: {exc}")
            logger.exception("[image_cleaner] 清理 Volume 失败")

    after = None
    try:
        after = docker_service.image_disk_usage()
    except Exception as exc:  # noqa: BLE001
        errors.append(f"image_disk_usage: {exc}")

    return {
        "mode": mode,
        "skipped": False,
        "reason": None,
        "images_deleted": images_deleted,
        "containers_removed": containers_removed,
        "build_cache_deleted": build_cache_deleted,
        "volumes_deleted": volumes_deleted,
        "freed_bytes": freed_bytes,
        "freed_mb": round(freed_bytes / (1024 * 1024), 2),
        "max_gb": max_gb,
        "before": before,
        "after": after,
        "errors": errors,
    }


def run_cleanup_from_settings() -> dict[str, Any]:
    """按系统设置执行一次清理（定时任务调用）。"""
    cfg = _load_prune_settings()
    if cfg["mode"] == "off":
        return run_cleanup(mode="off")
    return run_cleanup(
        mode=cfg["mode"],
        prune_build_cache=cfg["prune_build_cache"],
        remove_stopped=cfg["remove_stopped"],
        prune_volumes=cfg["prune_volumes"],
        max_gb=cfg["max_gb"],
    )


def _cleaner_loop() -> None:
    global _last_run_at
    # 启动后先等满一个周期再跑，避免每次重启后端立刻全量 prune
    _last_run_at = time.monotonic()
    logger.info("[image_cleaner] 定时清理线程已启动（周期可配置，轮询 %ds）", _POLL_SECONDS)
    while not _stop_event.wait(timeout=_POLL_SECONDS):
        try:
            cfg = _load_prune_settings()
            if cfg["mode"] == "off":
                continue
            interval_sec = cfg["interval_hours"] * 3600
            now = time.monotonic()
            if _last_run_at > 0 and (now - _last_run_at) < interval_sec:
                continue
            result = run_cleanup(
                mode=cfg["mode"],
                prune_build_cache=cfg["prune_build_cache"],
                remove_stopped=cfg["remove_stopped"],
                prune_volumes=cfg["prune_volumes"],
                max_gb=cfg["max_gb"],
            )
            _last_run_at = time.monotonic()
            if result.get("skipped"):
                continue
            logger.info(
                "[image_cleaner] 自动清理完成（周期 %dh，max_gb=%s）：镜像 %d · 容器 %d · "
                "构建缓存 %d · Volume %d · 释放 %.2f MB",
                cfg["interval_hours"],
                cfg["max_gb"] if cfg["max_gb"] > 0 else "unlimited",
                result.get("images_deleted", 0),
                result.get("containers_removed", 0),
                result.get("build_cache_deleted", 0),
                result.get("volumes_deleted", 0),
                result.get("freed_mb", 0.0),
            )
            if result.get("errors"):
                logger.warning("[image_cleaner] 部分错误：%s", "; ".join(result["errors"]))
        except Exception:  # noqa: BLE001
            logger.exception("[image_cleaner] 自动清理出错")


def start_background_cleaner() -> None:
    global _cleaner_thread
    if _cleaner_thread and _cleaner_thread.is_alive():
        return
    _stop_event.clear()
    _cleaner_thread = threading.Thread(
        target=_cleaner_loop, daemon=True, name="image-cleaner"
    )
    _cleaner_thread.start()


def stop_background_cleaner() -> None:
    _stop_event.set()
