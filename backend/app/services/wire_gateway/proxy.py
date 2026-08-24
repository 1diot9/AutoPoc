"""FastAPI app: Responses 入口 → Chat Completions 上游。"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, AsyncIterator

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse

from ...config import settings
from .convert import (
    StreamTranslator,
    build_chat_request,
    chat_response_to_responses,
    format_sse,
    make_id,
)
from .upstream import (
    chunk_has_error,
    extract_error_message,
    is_retryable_error_text,
    is_retryable_upstream,
    retry_delay_seconds,
)

log = logging.getLogger("autopoc.wire_gateway")

__version__ = "0.1.0"


def _max_retries() -> int:
    return max(0, int(getattr(settings, "wire_gateway_max_retries", 5) or 0))


def _retry_base() -> float:
    return max(0.1, float(getattr(settings, "wire_gateway_retry_base_seconds", 2.0) or 2.0))


def _retry_max() -> float:
    return max(_retry_base(), float(getattr(settings, "wire_gateway_retry_max_seconds", 60.0) or 60.0))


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
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "max_retries": _max_retries(),
        }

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
            return StreamingResponse(
                _stream_with_retries(
                    upstream_url=upstream_url,
                    chat_req=chat_req,
                    headers=headers,
                    model=str(chat_req.get("model") or model),
                    resp_id=resp_id,
                    reasoning_effort=reasoning_effort,
                ),
                media_type="text/event-stream",
                headers={
                    "Cache-Control": "no-cache",
                    "Connection": "keep-alive",
                    "X-Request-Id": resp_id,
                },
            )

        chat_req["stream"] = False
        last_status = 502
        last_body: Any = {"error": {"message": "upstream failed", "type": "proxy_error"}}
        for attempt in range(_max_retries() + 1):
            try:
                async with httpx.AsyncClient(
                    timeout=httpx.Timeout(600.0, connect=30.0)
                ) as client:
                    resp = await client.post(
                        upstream_url, json=chat_req, headers=headers
                    )
            except httpx.HTTPError as exc:
                detail = f"{type(exc).__name__}: {exc}"
                last_status = 502
                last_body = {"error": {"message": detail, "type": "proxy_error"}}
                if attempt >= _max_retries() or not is_retryable_error_text(detail):
                    return JSONResponse(status_code=last_status, content=last_body)
                delay = retry_delay_seconds(
                    attempt, base=_retry_base(), maximum=_retry_max()
                )
                log.warning(
                    "upstream non-stream transport error; retry in %.1fs (%s/%s): %s",
                    delay,
                    attempt + 1,
                    _max_retries(),
                    detail,
                )
                await asyncio.sleep(delay)
                continue

            last_status = resp.status_code
            last_body = _safe_json(resp)
            if resp.status_code < 400 and isinstance(last_body, dict):
                if chunk_has_error(last_body) and is_retryable_upstream(
                    payload=last_body
                ):
                    if attempt >= _max_retries():
                        break
                    delay = retry_delay_seconds(
                        attempt, base=_retry_base(), maximum=_retry_max()
                    )
                    log.warning(
                        "upstream non-stream soft error; retry in %.1fs (%s/%s): %s",
                        delay,
                        attempt + 1,
                        _max_retries(),
                        extract_error_message(last_body)[:200],
                    )
                    await asyncio.sleep(delay)
                    continue
                out = chat_response_to_responses(
                    last_body,
                    model=str(chat_req.get("model") or model),
                    resp_id=resp_id,
                    reasoning_effort=reasoning_effort,
                )
                return JSONResponse(out)

            if resp.status_code < 400:
                raise HTTPException(
                    status_code=502, detail="upstream returned non-object JSON"
                )

            if attempt >= _max_retries() or not is_retryable_upstream(
                status_code=resp.status_code, payload=last_body
            ):
                return JSONResponse(status_code=resp.status_code, content=last_body)

            delay = retry_delay_seconds(
                attempt, base=_retry_base(), maximum=_retry_max()
            )
            log.warning(
                "upstream non-stream HTTP %s; retry in %.1fs (%s/%s): %s",
                resp.status_code,
                delay,
                attempt + 1,
                _max_retries(),
                extract_error_message(last_body)[:200],
            )
            await asyncio.sleep(delay)

        return JSONResponse(status_code=last_status, content=last_body)

    return app


async def _stream_with_retries(
    *,
    upstream_url: str,
    chat_req: dict[str, Any],
    headers: dict[str, str],
    model: str,
    resp_id: str,
    reasoning_effort: str | None,
) -> AsyncIterator[bytes]:
    """未向客户端写出前可透明重试限流；已写出则发 response.failed 收尾。"""
    max_retries = _max_retries()
    last_error = "upstream stream failed"

    for attempt in range(max_retries + 1):
        outcome, last_error, events = await _try_one_upstream_stream(
            upstream_url=upstream_url,
            chat_req=chat_req,
            headers=headers,
            model=model,
            resp_id=resp_id,
            reasoning_effort=reasoning_effort,
        )
        if outcome == "ok":
            for item in events:
                yield item
            return

        if outcome == "retry":
            delay = retry_delay_seconds(
                attempt, base=_retry_base(), maximum=_retry_max()
            )
            log.warning(
                "upstream stream retryable error; retry in %.1fs (%s/%s): %s",
                delay,
                attempt + 1,
                max_retries,
                last_error[:200],
            )
            if attempt >= max_retries:
                break
            await asyncio.sleep(delay)
            continue

        # fail: already includes proper SSE framing
        for item in events:
            yield item
        return

    # retries exhausted with only retryable errors (nothing yielded yet)
    translator = StreamTranslator(
        model=model, resp_id=resp_id, reasoning_effort=reasoning_effort
    )
    for ev in translator.start_events():
        yield format_sse(ev).encode("utf-8")
    yield format_sse(
        _failed_event(
            resp_id,
            last_error,
            code="rate_limit_exceeded"
            if is_retryable_error_text(last_error)
            else "upstream_error",
        )
    ).encode("utf-8")
    yield b"data: [DONE]\n\n"


async def _try_one_upstream_stream(
    *,
    upstream_url: str,
    chat_req: dict[str, Any],
    headers: dict[str, str],
    model: str,
    resp_id: str,
    reasoning_effort: str | None,
) -> tuple[str, str, list[bytes]]:
    """跑一轮上游流。

    Returns:
        (outcome, error_message, sse_bytes)
        outcome: ``ok`` | ``retry`` | ``fail``
        ``retry`` 时 sse_bytes 为空（尚未写出给客户端）。
    """
    translator = StreamTranslator(
        model=model, resp_id=resp_id, reasoning_effort=reasoning_effort
    )
    out: list[bytes] = []
    buffered: list[dict[str, Any]] = []
    committed = False  # 已向客户端提交实质输出后不可再透明重试

    def flush_buffer() -> None:
        nonlocal committed
        for ev in buffered:
            out.append(format_sse(ev).encode("utf-8"))
        buffered.clear()
        committed = True

    def emit(events: list[dict[str, Any]]) -> None:
        if not events:
            return
        if committed:
            for ev in events:
                out.append(format_sse(ev).encode("utf-8"))
        else:
            buffered.extend(events)

    def fail(message: str, *, code: str) -> tuple[str, str, list[bytes]]:
        if not committed:
            if not translator.started:
                emit(translator.start_events())
            flush_buffer()
        out.append(
            format_sse(_failed_event(resp_id, message, code=code)).encode("utf-8")
        )
        out.append(b"data: [DONE]\n\n")
        return "fail", message, out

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
                    raw = await resp.aread()
                    detail = raw.decode("utf-8", errors="replace")[:500]
                    payload = None
                    try:
                        payload = json.loads(raw.decode("utf-8", errors="replace"))
                    except json.JSONDecodeError:
                        payload = None
                    if not committed and is_retryable_upstream(
                        status_code=resp.status_code, payload=payload, text=detail
                    ):
                        return "retry", detail or f"HTTP {resp.status_code}", []
                    return fail(
                        detail or f"HTTP {resp.status_code}",
                        code="rate_limit_exceeded"
                        if is_retryable_upstream(
                            status_code=resp.status_code, payload=payload, text=detail
                        )
                        else "upstream_error",
                    )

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

                    if chunk_has_error(chunk):
                        detail = extract_error_message(chunk) or data_str[:300]
                        if not committed and is_retryable_upstream(
                            payload=chunk, text=detail
                        ):
                            return "retry", detail, []
                        return fail(
                            detail,
                            code="rate_limit_exceeded"
                            if is_retryable_error_text(detail)
                            else "upstream_error",
                        )

                    events = translator.feed_chunk(chunk)
                    emit(events)
                    if not committed and _chunk_has_model_output(chunk):
                        flush_buffer()

                finish_events = translator.finish()
                emit(finish_events)
                if not committed:
                    flush_buffer()
                out.append(b"data: [DONE]\n\n")
                return "ok", "", out

    except Exception as exc:  # noqa: BLE001
        detail = f"{type(exc).__name__}: {exc}"
        if not committed and is_retryable_error_text(detail):
            return "retry", detail, []
        log.exception("stream proxy failed")
        return fail(detail, code="proxy_error")


def _chunk_has_model_output(chunk: dict[str, Any]) -> bool:
    choices = chunk.get("choices") or []
    if not choices or not isinstance(choices[0], dict):
        return False
    choice = choices[0]
    delta = choice.get("delta")
    if isinstance(delta, dict):
        if delta.get("content") or delta.get("reasoning_content") or delta.get("reasoning"):
            return True
        if delta.get("tool_calls"):
            return True
    msg = choice.get("message")
    if isinstance(msg, dict) and (msg.get("content") or msg.get("tool_calls")):
        return True
    # finish_reason 出现也视为已进入有效响应（便于后续错误不再 silently retry）
    if choice.get("finish_reason"):
        return True
    return False


def _failed_event(resp_id: str, message: str, *, code: str) -> dict[str, Any]:
    return {
        "type": "response.failed",
        "response": {
            "id": resp_id,
            "status": "failed",
            "error": {
                "code": code,
                "message": message[:800],
            },
        },
    }


def _safe_json(resp: httpx.Response) -> Any:
    try:
        return resp.json()
    except Exception:  # noqa: BLE001
        return {
            "error": {
                "message": (resp.text or "")[:500],
                "status_code": resp.status_code,
            }
        }
