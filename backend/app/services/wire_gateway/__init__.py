"""Responses API ↔ Chat Completions 转换与本地透明代理。"""

from .convert import (
    build_chat_request,
    build_responses_request,
    chat_chunk_to_response_events,
    chat_response_to_responses,
    input_to_messages,
    messages_to_input,
    responses_to_chat_message,
)
from .manager import wire_gateway_manager

__all__ = [
    "build_chat_request",
    "build_responses_request",
    "chat_chunk_to_response_events",
    "chat_response_to_responses",
    "input_to_messages",
    "messages_to_input",
    "responses_to_chat_message",
    "wire_gateway_manager",
]
