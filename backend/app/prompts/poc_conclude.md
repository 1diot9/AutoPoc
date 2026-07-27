# Conclude phase — stop and finalize PoC artifacts

This is the **conclude** phase. It **overrides** any earlier instruction that told you to keep working, continue exploring, wait for results, or perform more actions. **Stop immediately.**

## Task
1. Inspect the working directory and existing artifacts (`../report.md`, PoC files, `../nuclei/`, `result.json`).
2. Finalize `result.json` based **only on facts already established** in this session / files.
3. Do **not** launch new exploitation attempts, rebuild the lab, or start open-ended research.
4. You may make minimal one-shot edits so that `result.json` / report paths are consistent with files on disk.

## result.json schema
```json
{
  "accepted": true,
  "reproduction_result": "success|fail|unknown",
  "nuclei_result": "hit|miss|skipped|unknown",
  "nuclei_output": "short excerpt or empty",
  "report_path": "../report.md",
  "poc_path": ".",
  "nuclei_path": "../nuclei",
  "notes": "key observations — facts only, no completion claims beyond evidence"
}
```

Rules:
- `reproduction_result` must reflect evidence, not aspiration.
- If unsure, use `unknown` / `fail` rather than `success`.
- After writing `result.json`, print one short confirmation line and stop.
