"""上游限流识别 / 重试策略单测。"""

from __future__ import annotations

import unittest

from app.services.wire_gateway.upstream import (
    chunk_has_error,
    extract_error_message,
    is_retryable_upstream,
    retry_delay_seconds,
)


class TestUpstreamErrorDetect(unittest.TestCase):
    def test_aliyun_service_unavailable_chunk(self) -> None:
        chunk = {
            "error": {
                "code": "ServiceUnavailable",
                "param": None,
                "message": (
                    "An error occurred in model serving, error message is: "
                    "[Too many requests. Your requests are being throttled "
                    "due to system capacity limits. Please try again later.]"
                ),
                "type": "ServiceUnavailable",
            },
            "id": "chatcmpl-eeedbcf0-ee92-9478-abde-c77cc8e16f24",
        }
        self.assertTrue(chunk_has_error(chunk))
        self.assertTrue(is_retryable_upstream(payload=chunk))
        msg = extract_error_message(chunk)
        self.assertIn("Too many requests", msg)
        self.assertIn("ServiceUnavailable", msg)

    def test_http_429(self) -> None:
        self.assertTrue(is_retryable_upstream(status_code=429))
        self.assertTrue(is_retryable_upstream(status_code=503))
        self.assertFalse(is_retryable_upstream(status_code=400, text="bad request"))

    def test_retry_delay_grows(self) -> None:
        d0 = retry_delay_seconds(0, base=2.0, maximum=60.0)
        d2 = retry_delay_seconds(2, base=2.0, maximum=60.0)
        self.assertGreaterEqual(d0, 2.0)
        self.assertLessEqual(d0, 2.0 * 1.2 + 0.01)
        self.assertGreater(d2, d0)
        self.assertLessEqual(retry_delay_seconds(20, base=2.0, maximum=60.0), 60.0)


class TestCodexRateLimitText(unittest.TestCase):
    def test_capacity_throttle_detected(self) -> None:
        from app.services.codex_runner import _looks_like_rate_limit

        blob = (
            'stream disconnected before completion: data: {"error":{"code":'
            '"ServiceUnavailable","message":"[Too many requests. Your requests '
            'are being throttled due to system capacity limits.]"'
        )
        self.assertTrue(_looks_like_rate_limit(blob))


if __name__ == "__main__":
    unittest.main()
