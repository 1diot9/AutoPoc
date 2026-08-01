"""Tests for compose restart scan/fix and Docker Observer interrupt."""

from __future__ import annotations

import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from app.services.compose_restart import (
    find_restart_violations,
    fix_compose_restart_policies,
    rewrite_restart_to_no,
)
from app.services.docker_observer import DockerObserverConfig, DockerObserverRuntime


class ComposeRestartTests(unittest.TestCase):
    def test_rewrite_variants(self):
        src = (
            "services:\n"
            "  api:\n"
            '    restart: always\n'
            "  db:\n"
            '    restart: "yes"\n'
            "  cache:\n"
            "    restart: unless-stopped\n"
            "  worker:\n"
            "    restart: on-failure:3\n"
            "  ok:\n"
            '    restart: "no"\n'
        )
        out, n = rewrite_restart_to_no(src)
        self.assertEqual(n, 4)
        self.assertNotIn("always", out)
        self.assertNotIn("unless-stopped", out)
        self.assertIn('restart: "no"', out)
        self.assertEqual(len(find_restart_violations.__doc__ or ""), len(find_restart_violations.__doc__ or ""))

    def test_fix_files_and_sibling_docker(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            poc = root / "poc"
            docker = root / "docker"
            poc.mkdir()
            docker.mkdir()
            compose = docker / "docker-compose.yaml"
            compose.write_text(
                "services:\n  api:\n    restart: always\n    image: x\n",
                encoding="utf-8",
            )
            # Scan from poc/ should see sibling docker/
            viol = find_restart_violations(poc)
            self.assertEqual(len(viol), 1)
            fixed = fix_compose_restart_policies(poc)
            self.assertEqual(fixed, [compose])
            text = compose.read_text(encoding="utf-8")
            self.assertIn('restart: "no"', text)
            self.assertEqual(find_restart_violations(poc), [])


class DockerObserverTests(unittest.TestCase):
    def test_interrupt_on_forbidden_restart(self):
        with TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "docker-compose.yml").write_text(
                "services:\n  app:\n    restart: always\n",
                encoding="utf-8",
            )
            state = SimpleNamespace(
                abort_event=threading.Event(),
                observer_aborted=False,
                observer_reason="",
                observer_message="",
                proc_exited=False,
            )
            events: list[dict] = []
            cfg = DockerObserverConfig(enabled=True, work_dir=work, max_interrupts=2)
            rt = DockerObserverRuntime(cfg, state, on_event=events.append, interrupts_remaining=2)
            rt.observe(
                {
                    "type": "item.completed",
                    "item": {"type": "file_change", "path": "docker-compose.yml"},
                }
            )
            self.assertTrue(state.abort_event.is_set())
            self.assertTrue(state.observer_aborted)
            self.assertIn("restart", state.observer_reason)
            self.assertIn('restart: "no"', (work / "docker-compose.yml").read_text())
            self.assertTrue(any("compose restart" in str(e.get("text", "")) for e in events))


if __name__ == "__main__":
    unittest.main()
