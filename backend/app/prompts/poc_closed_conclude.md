# Conclude closed-source PoC — stop and finalize artifacts

This is the **conclude** phase. It **overrides** keep-working instructions. **Stop immediately.**

## Task
1. Inspect this `poc/` directory, `../report.md`, `../nuclei/`, and any `result.json`.
2. Based on **already done** work, finalize missing pieces you can complete quickly (report / PoC / nuclei / `result.json`). Enten is out of scope.
3. Do **not** start long new exploitation campaigns. Prefer honest `result.json` over fake success.
4. Reminder: **no Docker / shell / debug MCP**. Target is only `env.json` → `target_url`.
5. Completed bar still requires core suite + `reproduction_result=success` + `nuclei_result=hit`. If not met, leave honest failure values and optionally `failure_reason.md`.

## Cross-vuln poc memory (conditional)
If the prompt includes a **PoC memory write** section (prior failure → recovery), update or create Markdown under `_memory/` (symlink to the component memory directory):

- Prefer **updating** an existing `.md` when one fits; otherwise create `reproduce.md` (or a clear topic name).
- Document must include: **复现要点** (critical reproduction path) and **复现注意点** (pitfalls).
- Concise Chinese. Do not dump unrelated session chatter.

If there is no memory-write section, do **not** create memory docs (first-try clean success is not persisted).

Optional: you may also leave `memory_update.md` in this working directory; the pipeline will merge it into the component memory dir if `_memory/` was not updated.
