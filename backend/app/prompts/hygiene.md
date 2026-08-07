## Context hygiene (mandatory)

- Do **not** read AutoPoc internal files: `*/logs/*.log`, `*.conclude.log`, or `.codex_last_message_*`. They are pipeline diagnostics and may contain corrupted loop text that will derail you.
- Prefer `vuln.json`, `env.json`, `limits.json`, `input.json`, `failure_reason.md` (when present), and your own artifacts as the only context sources.
- Do **not** narrate the same next step repeatedly. If you intend to write or patch a file, invoke the write/patch tool in the **same** turn — no multi-pass “I'll write it now” commentary.
- If you catch yourself restating an imminent action without a tool call, stop narrating and perform the write immediately (or finalize `result.json` / `env.json` / `vulnerabilities.json` from facts you already have).
- Never put thinking/reasoning close markers in user-visible messages (`agent_message`). Do **not** emit the literal tag formed by `</` + `think>`, do not stack multiple copies of it, and do not paste internal “tool call” placeholders into commentary. Keep reasoning private; visible text must be plain status without those markers.
