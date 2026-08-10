"""实网：Responses→Chat 转换对接 Aliyun compatible-mode / glm-5.2。

密钥来源（不入库）：
1. AUTOPOC_WIRE_GW_TEST_BASE_URL + AUTOPOC_WIRE_GW_TEST_API_KEY
2. 否则读本机 data/app.db 中匹配 q5u0fhlaxxslwvm8 的 llm_providers 条目
无密钥则 skip。
"""

from __future__ import annotations

import json
import os
import sqlite3
import unittest
from pathlib import Path

import httpx

from app.services.wire_gateway.convert import (
    StreamTranslator,
    build_chat_request,
    chat_response_to_responses,
    format_sse,
)
from app.services.wire_gateway.manager import wire_gateway_manager

DEFAULT_BASE = (
    "https://llm-q5u0fhlaxxslwvm8.cn-beijing.maas.aliyuncs.com/compatible-mode/v1"
)
DEFAULT_MODEL = "glm-5.2"
# tests/ → backend/ → AutoPoc/
REPO_ROOT = Path(__file__).resolve().parents[2]
DB_PATH = REPO_ROOT / "data" / "app.db"


def _load_credentials() -> tuple[str, str] | None:
    base = (os.environ.get("AUTOPOC_WIRE_GW_TEST_BASE_URL") or "").strip()
    key = (os.environ.get("AUTOPOC_WIRE_GW_TEST_API_KEY") or "").strip()
    if base and key:
        return base.rstrip("/"), key
    if not DB_PATH.is_file():
        return None
    try:
        con = sqlite3.connect(str(DB_PATH))
        row = con.execute("SELECT llm_providers FROM app_settings LIMIT 1").fetchone()
        con.close()
    except sqlite3.Error:
        return None
    if not row or not row[0]:
        return None
    try:
        providers = json.loads(row[0])
    except json.JSONDecodeError:
        return None
    if not isinstance(providers, list):
        return None
    for p in providers:
        if not isinstance(p, dict):
            continue
        b = str(p.get("base_url") or "").rstrip("/")
        k = str(p.get("api_key") or "").strip()
        if "q5u0fhlaxxslwvm8" in b and k:
            return b, k
    # fallback: any provider that looks like aliyun compatible-mode
    for p in providers:
        if not isinstance(p, dict):
            continue
        b = str(p.get("base_url") or "").rstrip("/")
        k = str(p.get("api_key") or "").strip()
        if "compatible-mode/v1" in b and k:
            return b, k
    return None


_CREDS = _load_credentials()


@unittest.skipUnless(_CREDS, "no live wire-gateway credentials")
class TestWireGatewayLive(unittest.TestCase):
    base: str
    key: str
    model: str = DEFAULT_MODEL

    @classmethod
    def setUpClass(cls) -> None:
        assert _CREDS
        cls.base, cls.key = _CREDS
        cls.headers = {
            "Authorization": f"Bearer {cls.key}",
            "Content-Type": "application/json",
        }

    def test_upstream_chat_works_responses_fails(self) -> None:
        with httpx.Client(timeout=90.0) as client:
            chat = client.post(
                f"{self.base}/chat/completions",
                headers=self.headers,
                json={
                    "model": self.model,
                    "messages": [
                        {
                            "role": "user",
                            "content": "Reply with exactly OK",
                        }
                    ],
                    "max_tokens": 256,
                    "temperature": 0,
                    "stream": False,
                },
            )
            self.assertEqual(chat.status_code, 200, chat.text[:300])
            content = chat.json()["choices"][0]["message"].get("content") or ""
            self.assertIn("OK", content)

            resp = client.post(
                f"{self.base}/responses",
                headers=self.headers,
                json={
                    "model": self.model,
                    "input": "Reply with exactly OK",
                    "max_output_tokens": 256,
                    "stream": False,
                },
            )
            self.assertGreaterEqual(
                resp.status_code,
                400,
                "expected /responses to be unsupported for this model",
            )

    def test_convert_non_stream_roundtrip(self) -> None:
        responses_body = {
            "model": self.model,
            "input": "Reply with exactly the two letters OK and nothing else.",
            "max_output_tokens": 256,
            "temperature": 0,
            "stream": False,
        }
        chat_req = build_chat_request(responses_body)
        with httpx.Client(timeout=90.0) as client:
            upstream = client.post(
                f"{self.base}/chat/completions",
                headers=self.headers,
                json=chat_req,
            )
        self.assertEqual(upstream.status_code, 200, upstream.text[:400])
        chat_resp = upstream.json()
        converted = chat_response_to_responses(
            chat_resp, model=self.model, resp_id="resp_live"
        )
        self.assertEqual(converted["object"], "response")
        self.assertEqual(converted["status"], "completed")
        text = converted["output"][0]["content"][0]["text"]
        self.assertIn("OK", text)

    def test_convert_stream_events(self) -> None:
        responses_body = {
            "model": self.model,
            "input": "Reply with exactly OK",
            "max_output_tokens": 256,
            "temperature": 0,
            "stream": True,
        }
        chat_req = build_chat_request(responses_body)
        chat_req["stream"] = True
        translator = StreamTranslator(model=self.model, resp_id="resp_live_s")
        events: list[dict] = []
        with httpx.Client(timeout=120.0) as client:
            with client.stream(
                "POST",
                f"{self.base}/chat/completions",
                headers=self.headers,
                json=chat_req,
            ) as resp:
                self.assertEqual(resp.status_code, 200, resp.read()[:300] if resp.status_code >= 400 else "")
                for line in resp.iter_lines():
                    if not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if not data or data == "[DONE]":
                        if data == "[DONE]":
                            break
                        continue
                    chunk = json.loads(data)
                    events.extend(translator.feed_chunk(chunk))
        events.extend(translator.finish())
        types = [e["type"] for e in events]
        self.assertIn("response.created", types)
        self.assertEqual(types[-1], "response.completed")
        text = events[-1]["response"]["output"][0]["content"][0]["text"]
        self.assertIn("OK", text)
        # ensure SSE formatting works
        self.assertTrue(format_sse(events[0]).startswith("data: "))

    def test_local_proxy_non_stream(self) -> None:
        route = wire_gateway_manager.register(
            upstream_base=self.base, api_key=self.key
        )
        local = wire_gateway_manager.local_base_url(route.route_id)
        # wait briefly for server
        import time

        deadline = time.time() + 5
        while time.time() < deadline and not wire_gateway_manager.stats().get("running"):
            time.sleep(0.05)
        with httpx.Client(timeout=120.0) as client:
            # health
            h = client.get(f"http://127.0.0.1:{wire_gateway_manager.port}/health")
            self.assertEqual(h.status_code, 200, h.text)
            r = client.post(
                f"{local}/responses",
                headers={"Authorization": f"Bearer {self.key}"},
                json={
                    "model": self.model,
                    "input": "Reply with exactly OK",
                    "max_output_tokens": 256,
                    "temperature": 0,
                    "stream": False,
                },
            )
        self.assertEqual(r.status_code, 200, r.text[:500])
        body = r.json()
        self.assertEqual(body.get("object"), "response")
        self.assertEqual(body.get("status"), "completed")
        text = body["output"][0]["content"][0]["text"]
        self.assertIn("OK", text)


if __name__ == "__main__":
    unittest.main()
