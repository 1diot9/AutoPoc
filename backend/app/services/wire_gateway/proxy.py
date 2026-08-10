"""FastAPI app: Responses 入口 → Chat Completions 上游。"""

from __future__ import annotations

import json
import logging
from typing import Any, AsyncIterator

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse

from .convert import (
    StreamTranslator,
    build_chat_request,
    chat_response_to_responses,
    format_sse,
    make_id,
)

log = logging.getLogger("autopoc.wire_gateway")

__version__ = "0.1.0"


def create_app(get_route) -> FastAPI:
    """``get_route(route_id) -> {upstream_base, api_key} | None``."""

    app = FastAPI(title="AutoPoc wire gateway", version=__version__)

    def _resolve(route_id: str) -> dict[str, str]:
        info = get_route(route_id)
        if not info:
            raise HTTPException(status_code=404, detail=f"unknown route: {route_id}")
        upstream = str(info.get("upstream_base") or "").rstrip("/")
        if not upstream:
            raise HTTPException(status_code=500, detail="route missing upstream_base")
        return {
            "upstream_base": upstream,
            "api_key": str(info.get("api_key") or ""),
        }

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/r/{route_id}/v1/models")
    async def list_models(route_id: str) -> JSONResponse:
        route = _resolve(route_id)
        headers = {"Accept": "application/json"}
        if route["api_key"]:
            headers["Authorization"] = f"Bearer {route['api_key']}"
        url = f"{route['upstream_base']}/models"
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.get(url, headers=headers)
        return JSONResponse(status_code=resp.status_code, content=_safe_json(resp))

    @app.post("/r/{route_id}/v1/responses")
    async def handle_responses(route_id: str, request: Request):
        route = _resolve(route_id)
        body = await request.json()
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="body must be a JSON object")

        model = str(body.get("model") or "").strip()
        stream = bool(body.get("stream", False))
        resp_id = make_id("resp")
        reasoning = body.get("reasoning")
        reasoning_effort = (
            str(reasoning.get("effort"))
            if isinstance(reasoning, dict) and reasoning.get("effort")
            else None
        )

        chat_req = build_chat_request(body)
        if not chat_req.get("model"):
            chat_req["model"] = model

        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if route["api_key"]:
            headers["Authorization"] = f"Bearer {route['api_key']}"
        # Prefer client Authorization if present (passthrough), else registered key.
        auth = request.headers.get("authorization")
        if auth:
            headers["Authorization"] = auth

        upstream_url = f"{route['upstream_base']}/chat/completions"
        log.info(
            "proxy responses→chat route=%s model=%s stream=%s",
            route_id,
            chat_req.get("model"),
            stream,
        )

        if stream:
            chat_req["stream"] = True

            async def event_gen() -> AsyncIterator[bytes]:
                translator = StreamTranslator(
                    model=str(chat_req.get("model") or model),
                    resp_id=resp_id,
                    reasoning_effort=reasoning_effort,
                )
                try:
                    async with httpx.AsyncClient(
                        timeout=httpx.Timeout(600.0, connect=30.0)
                    ) as client:
                        async with client.stream(
                            "POST",
                            upstream_url,
                            json=chat_req,
                            headers=headers,
                        ) as resp:
                            if resp.status_code >= 400:
                                err = await resp.aread()
                                detail = err.decode("utf-8", errors="replace")[:500]
                                log.error(
                                    "upstream stream HTTP %s: %s",
                                    resp.status_code,
                                    detail,
                                )
                                for ev in translator.start_events():
                                    yield format_sse(ev).encode("utf-8")
                                yield format_sse(
                                    {
                                        "type": "response.failed",
                                        "response": {
                                            "id": resp_id,
                                            "status": "failed",
                                            "error": {
                                                "code": "upstream_error",
                                                "message": detail,
                                            },
                                        },
                                    }
                                ).encode("utf-8")
                                yield b"data: [DONE]\n\n"
                                return

                            async for line in resp.aiter_lines():
                                if not line.startswith("data:"):
                                    continue
                                data_str = line[5:].strip()
                                if not data_str:
                                    continue
                                if data_str == "[DONE]":
                                    break
                                try:
                                    chunk = json.loads(data_str)
                                except json.JSONDecodeError:
                                    continue
                                if not isinstance(chunk, dict):
                                    continue
                                for ev in translator.feed_chunk(chunk):
                                    yield format_sse(ev).encode("utf-8")

                    for ev in translator.finish():
                        yield format_sse(ev).encode("utf-8")
                    yield b"data: [DONE]\n\n"
                except Exception as exc:  # noqa: BLE001
                    log.exception("stream proxy failed")
                    yield format_sse(
                        {
                            "type": "response.failed",
                            "response": {
                                "id": resp_id,
                                "status": "failed",
                                "error": {
                                    "code": "proxy_error",
                                    "message": f"{type(exc).__name__}: {exc}",
                                },
                            },
                        }
                    ).encode("utf-8")
                    yield b"data: [DONE]\n\n"

            return StreamingResponse(
                event_gen(),
                media_type="text/event-stream",
                headers={
                    "Cache-Control": "no-cache",
                    "Connection": "keep-alive",
                    "X-Request-Id": resp_id,
                },
            )

        chat_req["stream"] = False
        async with httpx.AsyncClient(timeout=httpx.Timeout(600.0, connect=30.0)) as client:
            resp = await client.post(upstream_url, json=chat_req, headers=headers)
        if resp.status_code >= 400:
            return JSONResponse(
                status_code=resp.status_code,
                content=_safe_json(resp),
            )
        chat_resp = _safe_json(resp)
        if not isinstance(chat_resp, dict):
            raise HTTPException(status_code=502, detail="upstream returned non-object JSON")
        out = chat_response_to_responses(
            chat_resp,
            model=str(chat_req.get("model") or model),
            resp_id=resp_id,
            reasoning_effort=reasoning_effort,
        )
        return JSONResponse(out)

    return app


def _safe_json(resp: httpx.Response) -> Any:
    try:
        return resp.json()
    except Exception:  # noqa: BLE001
        return {"error": {"message": (resp.text or "")[:500], "status_code": resp.status_code}}
