"""懒启动本地 wire gateway（Responses → Chat Completions 透明代理）。"""

from __future__ import annotations

import hashlib
import logging
import threading
import time
from dataclasses import dataclass
from typing import Any

import uvicorn

from ...config import settings
from .proxy import create_app

log = logging.getLogger("autopoc.wire_gateway")


@dataclass(frozen=True)
class RouteInfo:
    route_id: str
    upstream_base: str
    api_key: str


class WireGatewayManager:
    """Process-local registry + uvicorn on 127.0.0.1."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._routes: dict[str, RouteInfo] = {}
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None
        self._host = "127.0.0.1"
        self._port = int(getattr(settings, "wire_gateway_port", 18765) or 18765)

    @property
    def port(self) -> int:
        return self._port

    def get_route(self, route_id: str) -> dict[str, str] | None:
        with self._lock:
            info = self._routes.get(route_id)
            if not info:
                return None
            return {
                "upstream_base": info.upstream_base,
                "api_key": info.api_key,
            }

    def register(self, *, upstream_base: str, api_key: str = "") -> RouteInfo:
        base = (upstream_base or "").rstrip("/")
        if not base:
            raise ValueError("upstream_base required")
        digest = hashlib.sha256(f"{base}\0{api_key}".encode("utf-8")).hexdigest()[:16]
        info = RouteInfo(route_id=digest, upstream_base=base, api_key=api_key or "")
        with self._lock:
            self._routes[info.route_id] = info
            self._ensure_started_locked()
        return info

    def local_base_url(self, route_id: str) -> str:
        return f"http://{self._host}:{self._port}/r/{route_id}/v1"

    def ensure_started(self) -> None:
        with self._lock:
            self._ensure_started_locked()

    def _ensure_started_locked(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._port = int(getattr(settings, "wire_gateway_port", 18765) or 18765)
        app = create_app(self.get_route)
        config = uvicorn.Config(
            app,
            host=self._host,
            port=self._port,
            log_level="warning",
            access_log=False,
        )
        server = uvicorn.Server(config)
        self._server = server

        def _run() -> None:
            try:
                server.run()
            except Exception:  # noqa: BLE001
                log.exception("wire gateway server exited with error")

        thread = threading.Thread(
            target=_run,
            name="autopoc-wire-gateway",
            daemon=True,
        )
        self._thread = thread
        thread.start()
        deadline = time.time() + 5.0
        while time.time() < deadline:
            if getattr(server, "started", False):
                log.info(
                    "wire gateway listening on http://%s:%s",
                    self._host,
                    self._port,
                )
                return
            if not thread.is_alive():
                break
            time.sleep(0.05)
        log.warning(
            "wire gateway start not confirmed yet (port=%s); requests may retry",
            self._port,
        )

    def stop(self) -> None:
        with self._lock:
            server = self._server
            thread = self._thread
            self._server = None
            self._thread = None
        if server is not None:
            server.should_exit = True
        if thread is not None and thread.is_alive():
            thread.join(timeout=3.0)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": bool(self._thread and self._thread.is_alive()),
                "host": self._host,
                "port": self._port,
                "routes": len(self._routes),
            }


wire_gateway_manager = WireGatewayManager()
