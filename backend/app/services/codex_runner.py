from __future__ import annotations

import json
import os
import re
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..config import settings

SESSION_RE = re.compile(r"session id:\s*([0-9a-fA-F-]+)", re.IGNORECASE)


@dataclass
class CodexResult:
    returncode: int
    stdout: str
    stderr: str
    session_id: str | None
    timed_out: bool = False


def extract_session(stderr: str, stdout: str = "") -> str | None:
    for text in (stderr, stdout):
        m = SESSION_RE.search(text)
        if m:
            return m.group(1)
    return None


def extract_json_objects(text: str) -> list[dict[str, Any]]:
    candidates: list[str] = []
    fence = re.findall(r"```(?:json)?\s*([\s\S]*?)```", text)
    candidates.extend(fence)
    candidates.append(text)

    found: list[dict[str, Any]] = []
    seen: set[str] = set()
    decoder = json.JSONDecoder()
    for chunk in candidates:
        s = chunk.strip()
        if not s:
            continue
        idx = 0
        while True:
            start = s.find("{", idx)
            if start < 0:
                break
            try:
                obj, end = decoder.raw_decode(s, start)
            except json.JSONDecodeError:
                idx = start + 1
                continue
            if isinstance(obj, dict):
                key = json.dumps(obj, sort_keys=True, ensure_ascii=False)
                if key not in seen:
                    seen.add(key)
                    found.append(obj)
            idx = start + end
    return found


def load_prompt(name: str) -> str:
    path = Path(__file__).resolve().parents[1] / "prompts" / name
    return path.read_text(encoding="utf-8")


class CodexRunner:
    def run(
        self,
        prompt: str,
        *,
        cwd: Path,
        timeout: int,
        log_path: Path | None = None,
        session_id: str | None = None,
    ) -> CodexResult:
        cwd.mkdir(parents=True, exist_ok=True)
        cmd = [settings.codex_bin]
        if session_id:
            cmd += ["exec", "resume", session_id]
        else:
            cmd += ["exec"]

        if settings.bypass_codex_sandbox:
            cmd.append("--dangerously-bypass-approvals-and-sandbox")
        if settings.skip_git_repo_check:
            cmd.append("--skip-git-repo-check")
        if settings.codex_model:
            cmd += ["--model", settings.codex_model]
        cmd += ["--cd", str(cwd), "--", prompt]

        env = os.environ.copy()
        started = time.time()
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                cwd=str(cwd),
                env=env,
                timeout=timeout,
            )
            result = CodexResult(
                returncode=proc.returncode,
                stdout=proc.stdout or "",
                stderr=proc.stderr or "",
                session_id=extract_session(proc.stderr or "", proc.stdout or "") or session_id,
            )
        except subprocess.TimeoutExpired as exc:
            stdout = (exc.stdout or b"").decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = (exc.stderr or b"").decode() if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            result = CodexResult(
                returncode=124,
                stdout=stdout,
                stderr=stderr + f"\n[autopoc] timed out after {timeout}s",
                session_id=extract_session(stderr, stdout) or session_id,
                timed_out=True,
            )

        if log_path:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            elapsed = time.time() - started
            log_path.write_text(
                "\n".join(
                    [
                        f"# cmd: {' '.join(cmd[:-1])} <prompt>",
                        f"# cwd: {cwd}",
                        f"# elapsed_sec: {elapsed:.1f}",
                        f"# returncode: {result.returncode}",
                        f"# session: {result.session_id}",
                        "",
                        "## STDERR",
                        result.stderr,
                        "",
                        "## STDOUT",
                        result.stdout,
                    ]
                ),
                encoding="utf-8",
            )
        return result


codex_runner = CodexRunner()
