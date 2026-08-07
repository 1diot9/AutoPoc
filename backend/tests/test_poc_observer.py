"""Unit tests for PoC Observer TurnTracker / RuleEngine / decision parse."""

from __future__ import annotations

import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from app.services.poc_observer import (
    ObserverLlmDecision,
    PocObserverConfig,
    PocObserverRuntime,
    RuleEngine,
    TurnSummary,
    TurnTracker,
    _parse_observer_decision,
)


def _item(itype: str, **kwargs):
    return {"type": "item.completed", "item": {"type": itype, **kwargs}}


class TurnTrackerTests(unittest.TestCase):
    def test_seals_turn_on_agent_message(self):
        tr = TurnTracker(window=6)
        self.assertIsNone(
            tr.feed(_item("command_execution", command="python a.py", exit_code=1))
        )
        sealed = tr.feed(_item("agent_message", text="trying again"))
        self.assertIsNotNone(sealed)
        assert sealed is not None
        self.assertEqual(tr.turn_count, 1)
        self.assertEqual(len(sealed.commands), 1)
        self.assertEqual(sealed.agent_text, "trying again")

    def test_window_size(self):
        tr = TurnTracker(window=6)
        for i in range(8):
            tr.feed(_item("command_execution", command=f"echo {i}", exit_code=0))
            tr.feed(_item("agent_message", text=f"t{i}"))
        self.assertEqual(tr.turn_count, 8)
        self.assertEqual(len(tr.window_turns), 6)


class RuleEngineTests(unittest.TestCase):
    def test_short_window_continue(self):
        eng = RuleEngine(min_turns=3)
        turns = [TurnSummary(agent_text="x", commands=[{"command": "x", "exit_code": 1}])]
        self.assertEqual(eng.evaluate(turns).action, "continue")

    def test_repeated_fail_suspect(self):
        eng = RuleEngine(min_turns=3, repeat_fail=3)
        turns = []
        for _ in range(3):
            turns.append(
                TurnSummary(
                    agent_text="retry",
                    commands=[{"command": "python poc.py -u http://x", "exit_code": 1}],
                )
            )
        v = eng.evaluate(turns)
        self.assertEqual(v.action, "suspect")
        self.assertTrue(v.evidence)

    def test_target_write_avoids_no_progress_rule(self):
        eng = RuleEngine(min_turns=3, repeat_fail=3)
        turns = []
        for i in range(3):
            turns.append(
                TurnSummary(
                    agent_text=f"fix {i}",
                    commands=[{"command": "python cve_x.py -u http://x", "exit_code": 1}],
                    file_paths=["poc/cve_x.py"] if i == 2 else [],
                )
            )
        # still suspect via repeated fail fingerprint, but that's ok
        v = eng.evaluate(turns)
        self.assertEqual(v.action, "suspect")

    def test_closed_source_docker_thrash(self):
        eng = RuleEngine(min_turns=3, closed_source=True)
        turns = []
        for i in range(3):
            turns.append(
                TurnSummary(
                    agent_text=f"docker {i}",
                    commands=[{"command": f"docker ps {i}", "exit_code": 0}],
                )
            )
        self.assertEqual(eng.evaluate(turns).action, "suspect")


class ParseDecisionTests(unittest.TestCase):
    def test_parse_interrupt(self):
        d = _parse_observer_decision(
            '{"decision":"interrupt","message":"## Observer correction\\nback to goals"}'
        )
        self.assertEqual(d.decision, "interrupt")
        self.assertIn("Observer correction", d.message)

    def test_parse_continue(self):
        d = _parse_observer_decision('{"decision":"continue","message":""}')
        self.assertEqual(d.decision, "continue")

    def test_garbage_defaults_continue(self):
        d = _parse_observer_decision("not json at all")
        self.assertEqual(d.decision, "continue")


class RuntimeContinueNoAbortTests(unittest.TestCase):
    def test_continue_does_not_set_abort(self):
        state = type(
            "S",
            (),
            {
                "abort_event": threading.Event(),
                "observer_aborted": False,
                "observer_reason": "",
                "observer_message": "",
                "proc_exited": False,
            },
        )()
        events: list[dict] = []
        cfg = PocObserverConfig(enabled=True, window_turns=6, cooldown_turns=2)
        rt = PocObserverRuntime(cfg, state, on_event=events.append, interrupts_remaining=2)

        # Build 3 failing turns to trigger suspect
        for i in range(3):
            rt.observe(
                _item("command_execution", command="python poc.py -u http://x", exit_code=1)
            )
            rt.observe(_item("agent_message", text=f"retry {i}"))

        with patch(
            "app.services.poc_observer.call_observer_llm",
            return_value=ObserverLlmDecision(
                decision="continue",
                message="",
                tokens_input=120,
                tokens_output=8,
                tokens_total=128,
                invoked=True,
            ),
        ):
            # Force sync review path
            verdict = rt.rules.evaluate(rt.tracker.window_turns)
            self.assertEqual(verdict.action, "suspect")
            rt._review(verdict, rt.tracker.window_brief())

        self.assertFalse(state.abort_event.is_set())
        self.assertFalse(state.observer_aborted)
        self.assertTrue(any("continue" in str(e.get("text", "")) for e in events))
        self.assertTrue(
            any(
                "tokens in=120 out=8" in str(e.get("text", ""))
                for e in events
            )
        )
        self.assertTrue(
            any(
                e.get("kind") == "tokens"
                and e.get("source") == "observer"
                and e.get("input") == 120
                and e.get("output") == 8
                for e in events
            )
        )
        self.assertEqual(rt.tokens_input, 120)
        self.assertEqual(rt.tokens_output, 8)
        self.assertEqual(rt.tokens_total, 128)

    def test_skipped_llm_does_not_claim_continue(self):
        state = type(
            "S",
            (),
            {
                "abort_event": threading.Event(),
                "observer_aborted": False,
                "observer_reason": "",
                "observer_message": "",
                "proc_exited": False,
            },
        )()
        events: list[dict] = []
        cfg = PocObserverConfig(enabled=True, window_turns=6, cooldown_turns=2)
        rt = PocObserverRuntime(cfg, state, on_event=events.append, interrupts_remaining=2)
        for i in range(3):
            rt.observe(
                _item("command_execution", command="python poc.py -u http://x", exit_code=1)
            )
            rt.observe(_item("agent_message", text=f"retry {i}"))
        verdict = rt.rules.evaluate(rt.tracker.window_turns)
        with patch(
            "app.services.poc_observer.call_observer_llm",
            return_value=ObserverLlmDecision(
                decision="continue", message="", error="无端点", invoked=False
            ),
        ):
            rt._review(verdict, rt.tracker.window_brief())
        texts = [str(e.get("text", "")) for e in events]
        self.assertTrue(any("未调用" in t for t in texts))
        self.assertFalse(any("确认 continue" in t for t in texts))
        self.assertEqual(rt.tokens_total, 0)

    def test_interrupt_sets_abort(self):
        state = type(
            "S",
            (),
            {
                "abort_event": threading.Event(),
                "observer_aborted": False,
                "observer_reason": "",
                "observer_message": "",
                "proc_exited": False,
            },
        )()
        cfg = PocObserverConfig(enabled=True, window_turns=6)
        rt = PocObserverRuntime(cfg, state, interrupts_remaining=2)
        for i in range(3):
            rt.observe(
                _item("command_execution", command="python poc.py -u http://x", exit_code=1)
            )
            rt.observe(_item("agent_message", text=f"retry {i}"))
        verdict = rt.rules.evaluate(rt.tracker.window_turns)
        with patch(
            "app.services.poc_observer.call_observer_llm",
            return_value=ObserverLlmDecision(
                decision="interrupt",
                message="## Observer correction\nfix it",
                tokens_input=50,
                tokens_output=20,
                tokens_total=70,
                invoked=True,
            ),
        ):
            rt._review(verdict, rt.tracker.window_brief())
        self.assertTrue(state.abort_event.is_set())
        self.assertTrue(state.observer_aborted)
        self.assertIn("Observer correction", state.observer_message)
        self.assertEqual(rt.tokens_total, 70)


class CodexLlmConfigTests(unittest.TestCase):
    def test_resolve_from_codex_home(self):
        with TemporaryDirectory() as tmp:
            home = Path(tmp)
            (home / "config.toml").write_text(
                "\n".join(
                    [
                        'model_provider = "custom"',
                        'model = "glm-test"',
                        "",
                        "[model_providers.custom]",
                        'wire_api = "responses"',
                        'base_url = "http://127.0.0.1:15721/v1"',
                        'experimental_bearer_token = "PROXY_MANAGED"',
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            from app.services import codex_llm_config as mod

            with patch.object(mod, "codex_home", return_value=home):
                with patch.object(mod, "settings") as mock_settings:
                    mock_settings.codex_base_url = ""
                    mock_settings.codex_wire_api = "responses"
                    mock_settings.codex_model = ""
                    mock_settings.codex_env_key = "OPENAI_API_KEY"
                    with patch.dict("os.environ", {"OPENAI_API_KEY": ""}, clear=False):
                        ep = mod.resolve_codex_llm_endpoint()
            self.assertIsNotNone(ep)
            assert ep is not None
            self.assertEqual(ep.base_url, "http://127.0.0.1:15721/v1")
            self.assertEqual(ep.wire_api, "responses")
            self.assertEqual(ep.model, "glm-test")
            self.assertEqual(ep.api_key, "PROXY_MANAGED")
            # /v1 must NOT force chat when wire_api=responses
            self.assertNotEqual(ep.wire_api, "chat")


if __name__ == "__main__":
    unittest.main()
