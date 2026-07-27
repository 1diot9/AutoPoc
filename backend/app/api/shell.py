from __future__ import annotations

import asyncio
import threading

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy.orm import joinedload

from ..models import SessionLocal, Vulnerability
from ..services.docker_service import docker_service

router = APIRouter(tags=["shell"])


@router.websocket("/ws/shell/{vuln_id}")
async def container_shell(websocket: WebSocket, vuln_id: int):
    await websocket.accept()

    with SessionLocal() as db:
        vuln = (
            db.query(Vulnerability)
            .options(joinedload(Vulnerability.docker_env))
            .filter(Vulnerability.id == vuln_id)
            .first()
        )
        if not vuln or not vuln.docker_env or not vuln.docker_env.container_id:
            await websocket.send_text("ERROR: docker env / container not found\r\n")
            await websocket.close()
            return
        container_id = vuln.docker_env.container_id
        status = docker_service.container_status(container_id)
        if status != "running":
            await websocket.send_text(f"ERROR: container status is {status}\r\n")
            await websocket.close()
            return

    try:
        sock_wrapper = docker_service.exec_create_interactive(container_id)
    except Exception as exc:  # noqa: BLE001
        await websocket.send_text(f"ERROR: {exc}\r\n")
        await websocket.close()
        return

    raw = getattr(sock_wrapper, "_sock", sock_wrapper)
    loop = asyncio.get_running_loop()

    def pump_docker_to_ws() -> None:
        try:
            while True:
                data = raw.recv(4096)
                if not data:
                    break
                fut = asyncio.run_coroutine_threadsafe(websocket.send_bytes(data), loop)
                fut.result(timeout=5)
        except Exception:  # noqa: BLE001
            return

    reader = threading.Thread(target=pump_docker_to_ws, daemon=True)
    reader.start()

    try:
        while True:
            message = await websocket.receive()
            if message.get("type") == "websocket.disconnect":
                break
            data = message.get("bytes")
            if data is None and message.get("text") is not None:
                data = message["text"].encode()
            if data:
                raw.send(data)
    except WebSocketDisconnect:
        pass
    finally:
        try:
            raw.close()
        except Exception:  # noqa: BLE001
            pass
