"""wire_gateway 纯转换单测（无网络）。"""

from __future__ import annotations

import unittest

from app.services.wire_gateway.convert import (
    StreamTranslator,
    build_chat_request,
    build_responses_request,
    chat_chunk_to_response_events,
    chat_response_to_responses,
    chat_usage_to_responses_usage,
    input_to_messages,
    messages_to_input,
    responses_to_chat_message,
)


class TestInputToMessages(unittest.TestCase):
    def test_string_input_with_instructions(self) -> None:
        msgs = input_to_messages(
            {"instructions": "be brief", "input": "hello"}
        )
        self.assertEqual(
            msgs,
            [
                {"role": "system", "content": "be brief"},
                {"role": "user", "content": "hello"},
            ],
        )

    def test_developer_role_maps_to_system(self) -> None:
        msgs = input_to_messages(
            {
                "input": [
                    {
                        "type": "message",
                        "role": "developer",
                        "content": [{"type": "input_text", "text": "sys"}],
                    },
                    {
                        "type": "message",
                        "role": "user",
                        "content": [{"type": "input_text", "text": "hi"}],
                    },
                ]
            }
        )
        self.assertEqual(msgs[0]["role"], "system")
        self.assertEqual(msgs[0]["content"], "sys")
        self.assertEqual(msgs[1]["role"], "user")
        self.assertEqual(msgs[1]["content"], "hi")

    def test_function_call_roundtrip_shape(self) -> None:
        msgs = input_to_messages(
            {
                "input": [
                    {
                        "type": "function_call",
                        "call_id": "call_1",
                        "name": "lookup",
                        "arguments": '{"q":"x"}',
                    },
                    {
                        "type": "function_call_output",
                        "call_id": "call_1",
                        "output": "result",
                    },
                ]
            }
        )
        self.assertEqual(msgs[0]["role"], "assistant")
        self.assertEqual(msgs[0]["tool_calls"][0]["id"], "call_1")
        self.assertEqual(msgs[0]["tool_calls"][0]["function"]["name"], "lookup")
        self.assertEqual(msgs[1]["role"], "tool")
        self.assertEqual(msgs[1]["tool_call_id"], "call_1")
        self.assertEqual(msgs[1]["content"], "result")


class TestBuildChatRequest(unittest.TestCase):
    def test_tools_and_max_tokens(self) -> None:
        req = build_chat_request(
            {
                "model": "glm-5.2",
                "input": "hi",
                "max_output_tokens": 128,
                "reasoning": {"effort": "high"},
                "tools": [
                    {
                        "type": "function",
                        "name": "ping",
                        "description": "ping",
                        "parameters": {"type": "object", "properties": {}},
                    }
                ],
            }
        )
        self.assertEqual(req["model"], "glm-5.2")
        self.assertEqual(req["max_tokens"], 128)
        self.assertEqual(req["reasoning_effort"], "high")
        self.assertEqual(req["tools"][0]["function"]["name"], "ping")
        self.assertFalse(req["stream"])


class TestBidirectionalRequest(unittest.TestCase):
    def test_chat_to_responses_and_back_messages(self) -> None:
        chat_body = {
            "model": "m",
            "messages": [
                {"role": "system", "content": "sys"},
                {"role": "user", "content": "hello"},
            ],
            "max_tokens": 50,
            "reasoning_effort": "low",
        }
        resp_req = build_responses_request(chat_body)
        self.assertEqual(resp_req["instructions"], "sys")
        self.assertEqual(resp_req["max_output_tokens"], 50)
        self.assertEqual(resp_req["reasoning"]["effort"], "low")

        chat_again = build_chat_request(resp_req)
        self.assertEqual(chat_again["messages"][0]["role"], "system")
        self.assertEqual(chat_again["messages"][1]["content"], "hello")
        self.assertEqual(chat_again["max_tokens"], 50)
        self.assertEqual(chat_again["reasoning_effort"], "low")


class TestChatResponseToResponses(unittest.TestCase):
    def test_text_output(self) -> None:
        chat = {
            "choices": [
                {
                    "message": {"role": "assistant", "content": "OK"},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": 3,
                "completion_tokens": 1,
                "total_tokens": 4,
            },
        }
        resp = chat_response_to_responses(chat, model="glm-5.2", resp_id="resp_test")
        self.assertEqual(resp["id"], "resp_test")
        self.assertEqual(resp["status"], "completed")
        self.assertEqual(resp["output"][0]["type"], "message")
        self.assertEqual(resp["output"][0]["content"][0]["text"], "OK")
        self.assertEqual(resp["usage"]["input_tokens"], 3)
        self.assertEqual(resp["usage"]["input_tokens_details"]["cached_tokens"], 0)

        chat_back = responses_to_chat_message(resp)
        self.assertEqual(chat_back["choices"][0]["message"]["content"], "OK")

    def test_cached_tokens_from_prompt_tokens_details(self) -> None:
        chat = {
            "choices": [
                {
                    "message": {"role": "assistant", "content": "OK"},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": 1200,
                "completion_tokens": 300,
                "total_tokens": 1500,
                "prompt_tokens_details": {"cached_tokens": 800},
            },
        }
        resp = chat_response_to_responses(chat, model="glm-5.2", resp_id="resp_c")
        self.assertEqual(resp["usage"]["input_tokens"], 1200)
        self.assertEqual(resp["usage"]["output_tokens"], 300)
        self.assertEqual(resp["usage"]["input_tokens_details"]["cached_tokens"], 800)

        chat_back = responses_to_chat_message(resp)
        self.assertEqual(chat_back["usage"]["prompt_tokens_details"]["cached_tokens"], 800)

    def test_tool_calls_are_top_level_output_items(self) -> None:
        chat = {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_abc",
                                "type": "function",
                                "function": {
                                    "name": "lookup",
                                    "arguments": '{"q":1}',
                                },
                            }
                        ],
                    },
                    "finish_reason": "tool_calls",
                }
            ],
            "usage": {},
        }
        resp = chat_response_to_responses(chat, model="m")
        types = [o["type"] for o in resp["output"]]
        self.assertIn("function_call", types)
        fc = next(o for o in resp["output"] if o["type"] == "function_call")
        self.assertEqual(fc["call_id"], "call_abc")
        self.assertEqual(fc["name"], "lookup")
        # Must not nest function_call inside message content
        for o in resp["output"]:
            if o["type"] == "message":
                for part in o.get("content") or []:
                    self.assertNotEqual(part.get("type"), "function_call")


class TestStreamTranslator(unittest.TestCase):
    def test_text_stream_events(self) -> None:
        chunks = [
            {
                "choices": [
                    {"delta": {"content": "He"}, "finish_reason": None}
                ]
            },
            {
                "choices": [
                    {"delta": {"content": "llo"}, "finish_reason": "stop"}
                ],
                "usage": {
                    "prompt_tokens": 2,
                    "completion_tokens": 1,
                    "total_tokens": 3,
                },
            },
        ]
        events = chat_chunk_to_response_events(chunks, model="m", resp_id="resp_s")
        types = [e["type"] for e in events]
        self.assertEqual(types[0], "response.created")
        self.assertIn("response.output_text.delta", types)
        self.assertEqual(types[-1], "response.completed")
        completed = events[-1]["response"]
        self.assertEqual(completed["id"], "resp_s")
        text = completed["output"][0]["content"][0]["text"]
        self.assertEqual(text, "Hello")

    def test_cached_tokens_on_final_usage_chunk(self) -> None:
        chunks = [
            {
                "choices": [
                    {"delta": {"content": "Hi"}, "finish_reason": "stop"}
                ]
            },
            {
                "usage": {
                    "prompt_tokens": 1200,
                    "completion_tokens": 2,
                    "total_tokens": 1202,
                    "prompt_tokens_details": {"cached_tokens": 800},
                }
            },
        ]
        events = chat_chunk_to_response_events(chunks, model="m", resp_id="resp_c")
        completed = events[-1]["response"]
        self.assertEqual(completed["usage"]["input_tokens"], 1200)
        self.assertEqual(completed["usage"]["output_tokens"], 2)
        self.assertEqual(
            completed["usage"]["input_tokens_details"]["cached_tokens"], 800
        )

    def test_tool_call_stream_top_level(self) -> None:
        chunks = [
            {
                "choices": [
                    {
                        "delta": {
                            "tool_calls": [
                                {
                                    "index": 0,
                                    "id": "call_1",
                                    "function": {
                                        "name": "ping",
                                        "arguments": "",
                                    },
                                }
                            ]
                        },
                        "finish_reason": None,
                    }
                ]
            },
            {
                "choices": [
                    {
                        "delta": {
                            "tool_calls": [
                                {
                                    "index": 0,
                                    "function": {"arguments": "{}"},
                                }
                            ]
                        },
                        "finish_reason": "tool_calls",
                    }
                ]
            },
        ]
        translator = StreamTranslator(model="m", resp_id="resp_t")
        events: list[dict] = []
        for c in chunks:
            events.extend(translator.feed_chunk(c))
        events.extend(translator.finish())
        completed = next(e for e in events if e["type"] == "response.completed")
        out_types = [o["type"] for o in completed["response"]["output"]]
        self.assertIn("function_call", out_types)
        fc = next(
            o for o in completed["response"]["output"] if o["type"] == "function_call"
        )
        self.assertEqual(fc["name"], "ping")
        self.assertEqual(fc["arguments"], "{}")


class TestChatUsageToResponsesUsage(unittest.TestCase):
    def test_openai_and_glm_details(self) -> None:
        usage = chat_usage_to_responses_usage(
            {
                "prompt_tokens": 100,
                "completion_tokens": 10,
                "total_tokens": 110,
                "prompt_tokens_details": {"cached_tokens": 80},
            }
        )
        self.assertEqual(usage["input_tokens"], 100)
        self.assertEqual(usage["input_tokens_details"]["cached_tokens"], 80)

    def test_deepseek_prompt_cache_hit_tokens(self) -> None:
        usage = chat_usage_to_responses_usage(
            {
                "prompt_tokens": 100,
                "completion_tokens": 10,
                "prompt_cache_hit_tokens": 60,
            }
        )
        self.assertEqual(usage["input_tokens_details"]["cached_tokens"], 60)

    def test_cache_write_tokens_passthrough(self) -> None:
        usage = chat_usage_to_responses_usage(
            {
                "prompt_tokens": 100,
                "completion_tokens": 1,
                "prompt_tokens_details": {
                    "cached_tokens": 40,
                    "cache_write_tokens": 20,
                },
            }
        )
        self.assertEqual(usage["input_tokens_details"]["cached_tokens"], 40)
        self.assertEqual(usage["input_tokens_details"]["cache_write_tokens"], 20)


class TestMessagesToInput(unittest.TestCase):
    def test_tool_messages(self) -> None:
        instructions, inp = messages_to_input(
            [
                {"role": "system", "content": "s"},
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "c1",
                            "type": "function",
                            "function": {"name": "f", "arguments": "{}"},
                        }
                    ],
                },
                {"role": "tool", "tool_call_id": "c1", "content": "out"},
            ]
        )
        self.assertEqual(instructions, "s")
        self.assertEqual(inp[0]["type"], "function_call")
        self.assertEqual(inp[1]["type"], "function_call_output")
        self.assertEqual(inp[1]["output"], "out")


class TestPrepareLlmForCodex(unittest.TestCase):
    def test_responses_passthrough(self) -> None:
        from app.services.llm_settings import ResolvedLlm, prepare_llm_for_codex

        src = ResolvedLlm(
            base_url="https://example.com/v1",
            wire_api="responses",
            model="m",
            env_key="OPENAI_API_KEY",
            api_key="k",
            reasoning_effort="",
            source="t",
        )
        out = prepare_llm_for_codex(src)
        self.assertIs(out, src)

    def test_chat_rewrites_to_local_gateway(self) -> None:
        from app.services.llm_settings import ResolvedLlm, prepare_llm_for_codex
        from app.services.wire_gateway.manager import wire_gateway_manager

        src = ResolvedLlm(
            base_url="https://llm.example.com/compatible-mode/v1",
            wire_api="chat",
            model="glm-5.2",
            env_key="OPENAI_API_KEY",
            api_key="sk-test",
            reasoning_effort="high",
            source="settings:worker:ali1",
        )
        out = prepare_llm_for_codex(src)
        assert out is not None
        self.assertEqual(out.wire_api, "responses")
        self.assertTrue(out.base_url.startswith("http://127.0.0.1:"))
        self.assertIn("/r/", out.base_url)
        self.assertTrue(out.base_url.endswith("/v1"))
        self.assertEqual(out.model, "glm-5.2")
        self.assertEqual(out.api_key, "sk-test")
        self.assertIn("wire_gateway", out.source)
        # 路由已注册即可；端口可能被本机已有进程占用
        route_id = out.base_url.rstrip("/").split("/")[-2]
        self.assertIsNotNone(wire_gateway_manager.get_route(route_id))


if __name__ == "__main__":
    unittest.main()
