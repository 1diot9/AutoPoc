"""Responses API ↔ Chat Completions 纯函数转换（无 I/O）。"""

from __future__ import annotations

import json
import time
import uuid
from typing import Any, Iterator


def make_id(prefix: str = "resp") -> str:
    return f"{prefix}_{uuid.uuid4().hex[:24]}"


def _content_parts_to_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return "" if content is None else str(content)
    parts: list[str] = []
    for c in content:
        if isinstance(c, str):
            parts.append(c)
            continue
        if not isinstance(c, dict):
            continue
        c_type = c.get("type", "")
        if c_type in ("input_text", "output_text", "text"):
            parts.append(str(c.get("text", "") or ""))
        elif c_type == "input_image":
            parts.append("[image]")
        else:
            text = c.get("text")
            if text is not None:
                parts.append(str(text))
    return "\n".join(p for p in parts if p)


def input_to_messages(body: dict[str, Any]) -> list[dict[str, Any]]:
    """Responses ``input`` (+ ``instructions``) → Chat Completions ``messages``."""
    instructions = body.get("instructions")
    inp = body.get("input", "")
    messages: list[dict[str, Any]] = []

    if instructions:
        messages.append({"role": "system", "content": str(instructions)})

    if isinstance(inp, str):
        if inp:
            messages.append({"role": "user", "content": inp})
        return messages

    if not isinstance(inp, list):
        return messages

    pending_tool_calls: list[dict[str, Any]] = []

    def flush_tool_calls() -> None:
        nonlocal pending_tool_calls
        if pending_tool_calls:
            messages.append(
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": list(pending_tool_calls),
                }
            )
            pending_tool_calls = []

    for item in inp:
        if isinstance(item, str):
            flush_tool_calls()
            messages.append({"role": "user", "content": item})
            continue
        if not isinstance(item, dict):
            continue

        item_type = item.get("type", "")

        if item_type == "function_call":
            call_id = str(item.get("call_id") or item.get("id") or make_id("call"))
            pending_tool_calls.append(
                {
                    "id": call_id,
                    "type": "function",
                    "function": {
                        "name": str(item.get("name") or ""),
                        "arguments": item.get("arguments")
                        if isinstance(item.get("arguments"), str)
                        else json.dumps(item.get("arguments") or {}, ensure_ascii=False),
                    },
                }
            )
            continue

        if item_type == "function_call_output":
            flush_tool_calls()
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": str(item.get("call_id") or ""),
                    "content": str(item.get("output") or ""),
                }
            )
            continue

        if item_type in ("message", "") or "role" in item:
            flush_tool_calls()
            role = str(item.get("role") or "user")
            if role == "developer":
                role = "system"
            content = item.get("content", "")
            if isinstance(content, list):
                # Preserve multimodal when possible for chat APIs that accept lists.
                chat_parts: list[dict[str, Any]] = []
                text_only: list[str] = []
                has_image = False
                for c in content:
                    if not isinstance(c, dict):
                        if c:
                            text_only.append(str(c))
                        continue
                    c_type = c.get("type", "")
                    if c_type in ("input_text", "output_text", "text"):
                        t = str(c.get("text") or "")
                        text_only.append(t)
                        chat_parts.append({"type": "text", "text": t})
                    elif c_type == "input_image":
                        has_image = True
                        url = c.get("image_url") or c.get("url") or ""
                        if isinstance(url, dict):
                            url = url.get("url") or ""
                        chat_parts.append(
                            {"type": "image_url", "image_url": {"url": str(url)}}
                        )
                if has_image and chat_parts:
                    messages.append({"role": role, "content": chat_parts})
                else:
                    messages.append(
                        {"role": role, "content": "\n".join(p for p in text_only if p)}
                    )
            else:
                messages.append({"role": role, "content": content})
            continue

        # Unknown typed items: skip rather than crash.
        flush_tool_calls()

    flush_tool_calls()
    return messages


def _tools_to_chat(tools: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not isinstance(tools, list):
        return out
    for t in tools:
        if not isinstance(t, dict):
            continue
        if t.get("type") not in (None, "function"):
            # Skip built-in Responses tools (web_search, etc.)
            if "name" not in t and "function" not in t:
                continue
        if "function" in t and isinstance(t["function"], dict):
            fn = t["function"]
        else:
            fn = t
        name = str(fn.get("name") or "").strip()
        if not name:
            continue
        out.append(
            {
                "type": "function",
                "function": {
                    "name": name,
                    "description": str(fn.get("description") or ""),
                    "parameters": fn.get("parameters")
                    if isinstance(fn.get("parameters"), dict)
                    else {"type": "object", "properties": {}},
                },
            }
        )
    return out


def build_chat_request(
    body: dict[str, Any],
    *,
    default_model: str = "",
) -> dict[str, Any]:
    """Responses request body → Chat Completions request body."""
    model = str(body.get("model") or default_model or "").strip()
    req: dict[str, Any] = {
        "model": model,
        "messages": input_to_messages(body),
        "stream": bool(body.get("stream", False)),
    }
    if body.get("temperature") is not None:
        req["temperature"] = body["temperature"]
    if body.get("top_p") is not None:
        req["top_p"] = body["top_p"]
    if body.get("max_output_tokens") is not None:
        req["max_tokens"] = body["max_output_tokens"]
    elif body.get("max_tokens") is not None:
        req["max_tokens"] = body["max_tokens"]

    reasoning = body.get("reasoning")
    if isinstance(reasoning, dict) and reasoning.get("effort"):
        req["reasoning_effort"] = reasoning["effort"]
    elif body.get("reasoning_effort"):
        req["reasoning_effort"] = body["reasoning_effort"]

    tools = _tools_to_chat(body.get("tools"))
    if tools:
        req["tools"] = tools
    if body.get("tool_choice") is not None:
        req["tool_choice"] = body["tool_choice"]
    return req


def messages_to_input(messages: list[dict[str, Any]]) -> tuple[str | None, list[dict[str, Any]]]:
    """Chat ``messages`` → Responses ``instructions`` + ``input`` list."""
    instructions: str | None = None
    inp: list[dict[str, Any]] = []
    system_parts: list[str] = []

    for msg in messages:
        if not isinstance(msg, dict):
            continue
        role = str(msg.get("role") or "user")
        if role == "system":
            system_parts.append(_content_parts_to_text(msg.get("content")))
            continue
        if role == "tool":
            inp.append(
                {
                    "type": "function_call_output",
                    "call_id": str(msg.get("tool_call_id") or ""),
                    "output": _content_parts_to_text(msg.get("content")),
                }
            )
            continue
        if role == "assistant" and msg.get("tool_calls"):
            content = msg.get("content")
            if content:
                inp.append(
                    {
                        "type": "message",
                        "role": "assistant",
                        "content": [
                            {
                                "type": "output_text",
                                "text": _content_parts_to_text(content),
                            }
                        ],
                    }
                )
            for tc in msg.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                call_id = str(tc.get("id") or make_id("call"))
                inp.append(
                    {
                        "type": "function_call",
                        "id": call_id,
                        "call_id": call_id,
                        "name": str(fn.get("name") or ""),
                        "arguments": str(fn.get("arguments") or "{}"),
                    }
                )
            continue

        # user / assistant message
        content = msg.get("content")
        parts: list[dict[str, Any]] = []
        if isinstance(content, list):
            for c in content:
                if isinstance(c, dict) and c.get("type") == "image_url":
                    url = c.get("image_url")
                    if isinstance(url, dict):
                        url = url.get("url")
                    parts.append(
                        {
                            "type": "input_text" if role == "user" else "output_text",
                            "text": f"[image:{url}]",
                        }
                    )
                elif isinstance(c, dict):
                    parts.append(
                        {
                            "type": "input_text" if role == "user" else "output_text",
                            "text": str(c.get("text") or ""),
                        }
                    )
                elif c:
                    parts.append(
                        {
                            "type": "input_text" if role == "user" else "output_text",
                            "text": str(c),
                        }
                    )
        else:
            parts.append(
                {
                    "type": "input_text" if role == "user" else "output_text",
                    "text": "" if content is None else str(content),
                }
            )
        inp.append({"type": "message", "role": role, "content": parts})

    if system_parts:
        instructions = "\n\n".join(p for p in system_parts if p)
    return instructions, inp


def build_responses_request(
    body: dict[str, Any],
    *,
    default_model: str = "",
) -> dict[str, Any]:
    """Chat Completions request body → Responses request body."""
    messages = body.get("messages") if isinstance(body.get("messages"), list) else []
    instructions, inp = messages_to_input(messages)
    req: dict[str, Any] = {
        "model": str(body.get("model") or default_model or "").strip(),
        "input": inp,
        "stream": bool(body.get("stream", False)),
    }
    if instructions:
        req["instructions"] = instructions
    if body.get("temperature") is not None:
        req["temperature"] = body["temperature"]
    if body.get("top_p") is not None:
        req["top_p"] = body["top_p"]
    if body.get("max_tokens") is not None:
        req["max_output_tokens"] = body["max_tokens"]
    if body.get("reasoning_effort"):
        req["reasoning"] = {"effort": body["reasoning_effort"]}
    tools = body.get("tools")
    if isinstance(tools, list) and tools:
        flat: list[dict[str, Any]] = []
        for t in tools:
            if not isinstance(t, dict):
                continue
            fn = t.get("function") if isinstance(t.get("function"), dict) else t
            flat.append(
                {
                    "type": "function",
                    "name": str(fn.get("name") or ""),
                    "description": str(fn.get("description") or ""),
                    "parameters": fn.get("parameters")
                    if isinstance(fn.get("parameters"), dict)
                    else {"type": "object", "properties": {}},
                }
            )
        if flat:
            req["tools"] = flat
    if body.get("tool_choice") is not None:
        req["tool_choice"] = body["tool_choice"]
    return req


def _as_nonneg_int(value: Any) -> int | None:
    if value is None:
        return None
    try:
        n = int(value)
    except (TypeError, ValueError):
        return None
    return max(0, n)


def _nested_int(obj: dict[str, Any], *path: str) -> int | None:
    cur: Any = obj
    for key in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return _as_nonneg_int(cur)


def _first_int(*candidates: int | None) -> int:
    for value in candidates:
        if value is not None:
            return value
    return 0


def extract_cached_tokens(usage: dict[str, Any]) -> int:
    """Chat Completions / Responses usage → 缓存命中 token（⊆ input）。"""
    return _first_int(
        _nested_int(usage, "input_tokens_details", "cached_tokens"),
        _nested_int(usage, "prompt_tokens_details", "cached_tokens"),
        _as_nonneg_int(usage.get("cached_input_tokens")),
        _as_nonneg_int(usage.get("prompt_cache_hit_tokens")),
        _as_nonneg_int(usage.get("cache_read_input_tokens")),
        _as_nonneg_int(usage.get("cached_tokens")),
    )


def extract_cache_write_tokens(usage: dict[str, Any]) -> int:
    return _first_int(
        _nested_int(usage, "input_tokens_details", "cache_write_tokens"),
        _nested_int(usage, "prompt_tokens_details", "cache_write_tokens"),
        _as_nonneg_int(usage.get("cache_write_input_tokens")),
        _as_nonneg_int(usage.get("cache_creation_input_tokens")),
    )


def chat_usage_to_responses_usage(usage: Any) -> dict[str, Any]:
    """Chat Completions usage → Responses usage（含 cached_tokens）。

    Codex 从 ``input_tokens_details.cached_tokens`` 映射 ``cached_input_tokens``。
    """
    if not isinstance(usage, dict):
        usage = {}
    tin = _first_int(
        _as_nonneg_int(usage.get("input_tokens")),
        _as_nonneg_int(usage.get("prompt_tokens")),
    )
    tout = _first_int(
        _as_nonneg_int(usage.get("output_tokens")),
        _as_nonneg_int(usage.get("completion_tokens")),
    )
    total = _first_int(_as_nonneg_int(usage.get("total_tokens")), tin + tout)
    cached = extract_cached_tokens(usage)
    cache_write = extract_cache_write_tokens(usage)
    details: dict[str, Any] = {"cached_tokens": cached}
    if cache_write:
        details["cache_write_tokens"] = cache_write
    return {
        "input_tokens": tin,
        "output_tokens": tout,
        "total_tokens": total,
        "input_tokens_details": details,
    }


def responses_usage_to_chat_usage(usage: Any) -> dict[str, Any]:
    converted = chat_usage_to_responses_usage(usage)
    details = converted.get("input_tokens_details")
    if not isinstance(details, dict):
        details = {"cached_tokens": 0}
    out: dict[str, Any] = {
        "prompt_tokens": converted["input_tokens"],
        "completion_tokens": converted["output_tokens"],
        "total_tokens": converted["total_tokens"],
        "prompt_tokens_details": {
            "cached_tokens": int(details.get("cached_tokens") or 0),
        },
    }
    cache_write = int(details.get("cache_write_tokens") or 0)
    if cache_write:
        out["prompt_tokens_details"]["cache_write_tokens"] = cache_write
    return out


def responses_to_chat_message(resp: dict[str, Any]) -> dict[str, Any]:
    """Responses response → a Chat Completions-style assistant message (+ usage)."""
    output = resp.get("output") if isinstance(resp.get("output"), list) else []
    text_parts: list[str] = []
    tool_calls: list[dict[str, Any]] = []
    for item in output:
        if not isinstance(item, dict):
            continue
        itype = item.get("type")
        if itype == "message":
            text_parts.append(_content_parts_to_text(item.get("content")))
        elif itype == "function_call":
            call_id = str(item.get("call_id") or item.get("id") or make_id("call"))
            tool_calls.append(
                {
                    "id": call_id,
                    "type": "function",
                    "function": {
                        "name": str(item.get("name") or ""),
                        "arguments": str(item.get("arguments") or "{}"),
                    },
                }
            )
        elif itype == "output_text":
            text_parts.append(str(item.get("text") or ""))

    message: dict[str, Any] = {
        "role": "assistant",
        "content": "\n".join(p for p in text_parts if p) or (None if tool_calls else ""),
    }
    if tool_calls:
        message["tool_calls"] = tool_calls

    usage = resp.get("usage") if isinstance(resp.get("usage"), dict) else {}
    return {
        "id": str(resp.get("id") or make_id("chatcmpl")),
        "object": "chat.completion",
        "created": int(resp.get("created_at") or time.time()),
        "model": str(resp.get("model") or ""),
        "choices": [
            {
                "index": 0,
                "message": message,
                "finish_reason": "tool_calls" if tool_calls else "stop",
            }
        ],
        "usage": responses_usage_to_chat_usage(usage),
    }


def chat_response_to_responses(
    chat_resp: dict[str, Any],
    *,
    model: str,
    resp_id: str | None = None,
    reasoning_effort: str | None = None,
) -> dict[str, Any]:
    """Non-streaming Chat Completions response → Responses API response."""
    resp_id = resp_id or make_id("resp")
    choice = (chat_resp.get("choices") or [{}])[0]
    if not isinstance(choice, dict):
        choice = {}
    message = choice.get("message") if isinstance(choice.get("message"), dict) else {}
    content_text = message.get("content")
    if content_text is None:
        content_text = ""
    else:
        content_text = str(content_text)

    output: list[dict[str, Any]] = []
    msg_id = make_id("msg")
    if content_text or not message.get("tool_calls"):
        output.append(
            {
                "id": msg_id,
                "type": "message",
                "role": "assistant",
                "status": "completed",
                "content": [
                    {
                        "type": "output_text",
                        "text": content_text,
                        "annotations": [],
                    }
                ],
            }
        )

    for tc in message.get("tool_calls") or []:
        if not isinstance(tc, dict):
            continue
        fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
        call_id = str(tc.get("id") or make_id("call"))
        output.append(
            {
                "id": call_id,
                "type": "function_call",
                "call_id": call_id,
                "name": str(fn.get("name") or ""),
                "arguments": str(fn.get("arguments") or "{}"),
                "status": "completed",
            }
        )

    usage = chat_resp.get("usage") if isinstance(chat_resp.get("usage"), dict) else {}
    return {
        "id": resp_id,
        "object": "response",
        "created_at": int(time.time()),
        "status": "completed",
        "model": model or str(chat_resp.get("model") or ""),
        "output": output,
        "usage": chat_usage_to_responses_usage(usage),
        "parallel_tool_calls": True,
        "previous_response_id": None,
        "reasoning": {"effort": reasoning_effort or "medium", "summary": "auto"},
        "text": {"format": {"type": "text"}},
        "tools": [],
        "truncation": "disabled",
    }


class StreamTranslator:
    """Incremental Chat Completions SSE chunks → Responses SSE event dicts."""

    def __init__(
        self,
        *,
        model: str,
        resp_id: str | None = None,
        reasoning_effort: str | None = None,
    ) -> None:
        self.model = model
        self.resp_id = resp_id or make_id("resp")
        self.reasoning_effort = reasoning_effort
        self.created = int(time.time())
        self.msg_id = make_id("msg")
        self.full_text = ""
        self.total_input = 0
        self.total_output = 0
        self.total_cached = 0
        self.total_cache_write = 0
        self.output_index = 0
        self.msg_closed = False
        self.started = False
        self.active_tool_calls: dict[int, dict[str, Any]] = {}
        self.completed_tool_calls: list[dict[str, Any]] = []
        self._finished = False

    def _ingest_chat_usage(self, usage: Any) -> None:
        converted = chat_usage_to_responses_usage(usage)
        self.total_input = int(converted["input_tokens"] or 0)
        self.total_output = int(converted["output_tokens"] or 0)
        details = converted.get("input_tokens_details")
        if not isinstance(details, dict):
            details = {}
        self.total_cached = int(details.get("cached_tokens") or 0)
        self.total_cache_write = int(details.get("cache_write_tokens") or 0)

    def _responses_usage(self) -> dict[str, Any]:
        details: dict[str, Any] = {"cached_tokens": self.total_cached}
        if self.total_cache_write:
            details["cache_write_tokens"] = self.total_cache_write
        return {
            "input_tokens": self.total_input,
            "output_tokens": self.total_output,
            "total_tokens": self.total_input + self.total_output,
            "input_tokens_details": details,
        }

    def start_events(self) -> list[dict[str, Any]]:
        self.started = True
        empty = {
            "id": self.resp_id,
            "object": "response",
            "created_at": self.created,
            "status": "in_progress",
            "model": self.model,
            "output": [],
            "usage": None,
        }
        return [
            {"type": "response.created", "response": empty},
            {"type": "response.in_progress", "response": empty},
            {
                "type": "response.output_item.added",
                "output_index": 0,
                "item": {
                    "id": self.msg_id,
                    "type": "message",
                    "role": "assistant",
                    "status": "in_progress",
                    "content": [],
                },
            },
            {
                "type": "response.content_part.added",
                "output_index": 0,
                "content_index": 0,
                "part": {"type": "output_text", "text": "", "annotations": []},
            },
        ]

    def _close_msg_item(self) -> list[dict[str, Any]]:
        if self.msg_closed:
            return []
        self.msg_closed = True
        events = [
            {
                "type": "response.content_part.done",
                "output_index": 0,
                "content_index": 0,
                "part": {
                    "type": "output_text",
                    "text": self.full_text,
                    "annotations": [],
                },
            },
            {
                "type": "response.output_item.done",
                "output_index": 0,
                "item": {
                    "id": self.msg_id,
                    "type": "message",
                    "role": "assistant",
                    "status": "completed",
                    "content": [
                        {
                            "type": "output_text",
                            "text": self.full_text,
                            "annotations": [],
                        }
                    ],
                },
            },
        ]
        self.output_index = 1
        return events

    def feed_chunk(self, chunk: dict[str, Any]) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        if not self.started:
            events.extend(self.start_events())

        choices = chunk.get("choices") or []
        if not choices:
            u = chunk.get("usage")
            if isinstance(u, dict):
                self._ingest_chat_usage(u)
            return events

        choice = choices[0] if isinstance(choices[0], dict) else {}
        delta = choice.get("delta") if isinstance(choice.get("delta"), dict) else {}
        finish_reason = choice.get("finish_reason")

        reasoning = delta.get("reasoning_content") or delta.get("reasoning")
        if reasoning:
            events.append(
                {
                    "type": "response.reasoning_text.delta",
                    "item_id": self.msg_id,
                    "output_index": 0,
                    "content_index": 0,
                    "delta": str(reasoning),
                }
            )

        text = delta.get("content")
        if text:
            self.full_text += str(text)
            events.append(
                {
                    "type": "response.output_text.delta",
                    "item_id": self.msg_id,
                    "output_index": 0,
                    "content_index": 0,
                    "delta": str(text),
                }
            )

        for tc in delta.get("tool_calls") or []:
            if not isinstance(tc, dict):
                continue
            tc_index = int(tc.get("index") or 0)
            tc_id = tc.get("id")
            fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}

            known_ids = {t.get("id") for t in self.active_tool_calls.values()}
            if tc_id and tc_id not in known_ids:
                events.extend(self._close_msg_item())
                self.active_tool_calls[tc_index] = {
                    "id": str(tc_id),
                    "name": str(fn.get("name") or ""),
                    "arguments": str(fn.get("arguments") or ""),
                }
                events.append(
                    {
                        "type": "response.output_item.added",
                        "output_index": self.output_index + tc_index,
                        "item": {
                            "id": str(tc_id),
                            "type": "function_call",
                            "call_id": str(tc_id),
                            "name": str(fn.get("name") or ""),
                            "arguments": "",
                            "status": "in_progress",
                        },
                    }
                )
            elif tc_index in self.active_tool_calls:
                args_delta = str(fn.get("arguments") or "")
                self.active_tool_calls[tc_index]["arguments"] += args_delta
                if not self.active_tool_calls[tc_index]["name"] and fn.get("name"):
                    self.active_tool_calls[tc_index]["name"] = str(fn.get("name"))
                events.append(
                    {
                        "type": "response.function_call_arguments.delta",
                        "item_id": self.active_tool_calls[tc_index]["id"],
                        "output_index": self.output_index + tc_index,
                        "delta": args_delta,
                    }
                )

        if finish_reason == "tool_calls":
            events.extend(self._close_msg_item())
            for tc_index, tc_info in sorted(self.active_tool_calls.items()):
                self.completed_tool_calls.append(tc_info)
                events.append(
                    {
                        "type": "response.function_call_arguments.done",
                        "item_id": tc_info["id"],
                        "output_index": self.output_index + tc_index,
                        "arguments": tc_info["arguments"],
                    }
                )
                events.append(
                    {
                        "type": "response.output_item.done",
                        "output_index": self.output_index + tc_index,
                        "item": {
                            "id": tc_info["id"],
                            "type": "function_call",
                            "call_id": tc_info["id"],
                            "name": tc_info["name"],
                            "arguments": tc_info["arguments"],
                            "status": "completed",
                        },
                    }
                )
            self.active_tool_calls.clear()

        u = chunk.get("usage")
        if isinstance(u, dict):
            self._ingest_chat_usage(u)
        return events

    def finish(self) -> list[dict[str, Any]]:
        if self._finished:
            return []
        self._finished = True
        events: list[dict[str, Any]] = []
        if not self.started:
            events.extend(self.start_events())
        events.extend(self._close_msg_item())
        for tc_index, tc_info in sorted(self.active_tool_calls.items()):
            if tc_info not in self.completed_tool_calls:
                self.completed_tool_calls.append(tc_info)
            events.append(
                {
                    "type": "response.function_call_arguments.done",
                    "item_id": tc_info["id"],
                    "output_index": self.output_index + tc_index,
                    "arguments": tc_info["arguments"],
                }
            )
            events.append(
                {
                    "type": "response.output_item.done",
                    "output_index": self.output_index + tc_index,
                    "item": {
                        "id": tc_info["id"],
                        "type": "function_call",
                        "call_id": tc_info["id"],
                        "name": tc_info["name"],
                        "arguments": tc_info["arguments"],
                        "status": "completed",
                    },
                }
            )
        self.active_tool_calls.clear()

        output_items: list[dict[str, Any]] = []
        if self.full_text or not self.completed_tool_calls:
            output_items.append(
                {
                    "id": self.msg_id,
                    "type": "message",
                    "role": "assistant",
                    "status": "completed",
                    "content": [
                        {
                            "type": "output_text",
                            "text": self.full_text,
                            "annotations": [],
                        }
                    ],
                }
            )
        for tc in self.completed_tool_calls:
            output_items.append(
                {
                    "id": tc["id"],
                    "type": "function_call",
                    "call_id": tc["id"],
                    "name": tc["name"],
                    "arguments": tc["arguments"],
                    "status": "completed",
                }
            )

        events.append(
            {
                "type": "response.completed",
                "response": {
                    "id": self.resp_id,
                    "object": "response",
                    "created_at": self.created,
                    "status": "completed",
                    "model": self.model,
                    "output": output_items,
                    "usage": self._responses_usage(),
                    "parallel_tool_calls": True,
                    "previous_response_id": None,
                    "reasoning": {
                        "effort": self.reasoning_effort or "medium",
                        "summary": "auto",
                    },
                    "text": {"format": {"type": "text"}},
                    "tools": [],
                    "truncation": "disabled",
                },
            }
        )
        return events


def chat_chunk_to_response_events(
    chunks: Iterator[dict[str, Any]] | list[dict[str, Any]],
    *,
    model: str,
    resp_id: str | None = None,
    reasoning_effort: str | None = None,
) -> list[dict[str, Any]]:
    """Convenience: feed all chat stream chunks and return Responses events."""
    translator = StreamTranslator(
        model=model, resp_id=resp_id, reasoning_effort=reasoning_effort
    )
    events: list[dict[str, Any]] = []
    for chunk in chunks:
        events.extend(translator.feed_chunk(chunk))
    events.extend(translator.finish())
    return events


def format_sse(data: dict[str, Any]) -> str:
    return f"data: {json.dumps(data, ensure_ascii=False)}\n\n"
