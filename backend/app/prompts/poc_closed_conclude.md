# Conclude closed-source PoC — stop and finalize artifacts

This is the **conclude** phase. It **overrides** keep-working instructions. **Stop immediately.**

## Task
1. Inspect this `poc/` directory, `../report.md`, `../nuclei/`, and any `result.json`.
2. Based on **already done** work, finalize missing pieces you can complete quickly (report / PoC / nuclei / `result.json`). Enten is out of scope.
3. Do **not** start long new exploitation campaigns. Prefer honest `result.json` over fake success.
4. Reminder: **no Docker / shell / debug MCP**. Target is only `env.json` → `target_url`.
5. Completed bar still requires core suite + `reproduction_result=success` + `nuclei_result=hit`. If not met, leave honest failure values and optionally `failure_reason.md`.

## Cross-vuln poc memory (conditional)
If the prompt includes a **PoC memory write** section (prior failure / long wall-clock → recovery), create only
`memory_candidate.json` in this working directory. **Do not modify `_memory/`**: it contains
published cross-vulnerability entries and the pipeline publishes a candidate only after a normal
Reviewer pass.

- Follow the JSON schema injected with the memory-write section.
- Write concise Chinese, reusable diagnostic conditions and harmless validation signals only.
- Do not include a CVE ID, exploit/payload chain, command, endpoint, target address, wait timing,
  or a completion claim; those belong in this vulnerability’s artifacts.

If there is no memory-write section, do **not** create memory docs (first-try clean short success is not persisted).
