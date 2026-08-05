# Conclude phase — stop and finalize PoC artifacts

This is the **conclude** phase. It **overrides** any earlier instruction that told you to keep working, continue exploring, wait for results, or perform more actions. **Stop immediately.**

## Task
1. Inspect the working directory and existing artifacts (`../report.md`, PoC files, `../nuclei/`, `../exp/`, `result.json`).
2. Finalize `result.json` based **only on facts already established** in this session / files.
3. Do **not** launch new exploitation attempts, rebuild the lab, or start open-ended research.
4. You may make minimal one-shot edits so that `result.json` / report paths are consistent with files on disk.
5. Language check (minimal edits only): if `../report.md` or PoC `-h`/`--help`/comments are still English, convert them to Chinese before writing `result.json`.
6. PoC language check: the deliverable PoC must be a **generic Python (`.py`) verification script** (CLI target args; not container-lab-only). If only a non-Python or lab-hardcoded script exists but exploit steps are already clear, do a minimal rewrite from confirmed facts (no new research); otherwise leave as-is and reflect honesty in `result.json` / notes. Also check filename: rename to `cve_{year}_{number}.py` (CVE known) or `{component}_{description}.py` (no CVE) if current name is a generic `exploit.py` / `poc.py` / etc.
7. If exploit logic is already clear in PoC/report but `../exp/` lacks a paired `.go`+`.yml` under `{app}/`, add a best-effort Enten module from confirmed facts only (no new research). Spec: `templates/enten-format.md`. For code-execution vulns, include a base64 bytecode/payload attack when the confirmed path supports it; do not invent unsupported loaders.
8. **Always write `failure_reason.md`** in this working directory (facts only). Later resumes/reruns will read it by path. Cover: why the phase is not pipeline-`completed`, what is missing or wrong (`report` / PoC / nuclei / Enten / reproduction / nuclei hit), what was already tried, and concrete next steps. Prefer Chinese for the body text.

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
  "exp_path": "../exp",
  "notes": "key observations — facts only, no completion claims beyond evidence"
}
```

## failure_reason.md (mandatory in conclude)
```markdown
# poc phase failure reason

## Summary
（一句话说明为何未达 completed）

## Missing or incorrect
- …

## What was attempted
- …

## Blockers
- …

## Suggested next steps
- …
```

Rules:
- `reproduction_result` must reflect evidence, not aspiration.
- If unsure, use `unknown` / `fail` rather than `success`.
- Pipeline **completed** requires: full suite (`../report.md` + PoC + `../nuclei/*.yaml` + paired `../exp/{app}/*.go`+`*.yml`) **and** `reproduction_result=success` **and** `nuclei_result=hit`. Write honest values even if that means the phase will be marked failed.
- Prefer filling any missing required artifacts from confirmed facts; set `exp_path` only if files exist.
- After writing `result.json` and `failure_reason.md`, print one short confirmation line and stop.

## Cross-vuln poc memory (conditional)
If the prompt includes a **PoC memory write** section (prior failure → recovery), update or create Markdown under `_memory/` (symlink to the component memory directory):

- Prefer **updating** an existing `.md` when one fits; otherwise create `reproduce.md` (or a clear topic name).
- Document must include: **复现要点** (critical reproduction path) and **复现注意点** (pitfalls).
- Concise Chinese. Do not dump unrelated session chatter.

If there is no memory-write section, do **not** create memory docs (first-try clean success is not persisted).

Optional: you may also leave `memory_update.md` in this working directory; the pipeline will merge it into the component memory dir if `_memory/` was not updated.
