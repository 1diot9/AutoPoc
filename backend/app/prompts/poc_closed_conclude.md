# Conclude closed-source PoC — stop and finalize artifacts

This is the **conclude** phase. It **overrides** keep-working instructions. **Stop immediately.**

## Task
1. Inspect this `poc/` directory, `../report.md`, `../nuclei/`, `../exp/`, and any `result.json`.
2. Based on **already done** work, finalize missing pieces you can complete quickly (report / PoC / nuclei / Enten / `result.json`).
3. Do **not** start long new exploitation campaigns. Prefer honest `result.json` over fake success.
4. Reminder: **no Docker / shell / debug MCP**. Target is only `env.json` → `target_url`.
5. Completed bar still requires full suite + `reproduction_result=success` + `nuclei_result=hit`. If not met, leave honest failure values and optionally `failure_reason.md`.
