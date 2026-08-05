# PoC focus work (compat entry)

Pipeline selects a **focus-specific** prompt at runtime (resume **or** fresh session with prior on-disk work):

| Focus | Prompt file | When |
|-------|-------------|------|
| artifacts | `poc_resume_artifacts.md` | Missing `report.md` / PoC / nuclei / Enten on disk |
| reproduce | `poc_resume_reproduce.md` | Suite on disk but `reproduction_result` ≠ `success` |
| nuclei | `poc_resume_nuclei.md` | Suite on disk, repro=`success`, but `nuclei_result` ≠ `hit` |

If this file is loaded directly, treat it as the **artifacts** focus (same goals as `poc_resume_artifacts.md`).

Continue AutoPoc PoC work for the vulnerability in `vuln.json` / `env.json`
(new or resumed Codex session). On-disk files are authoritative — do not assume prior chat memory.

## Context
- A previous turn already researched and/or partially reproduced this issue.
- Do **not** restart from scratch. Reuse prior findings and files already on disk.
- Prefer the **Pipeline progress scan** section (if present) over re-litigating inventory.
- If `failure_reason.md` exists, **read it** and prioritize fixing those blockers (unless User direction overrides).
- If a **PoC memory catalog** section is present, `Read` relevant `_memory/*.md` on demand.

## Goals (unchanged completed bar)
1. Finish reproducing against the lab only (`target_url` / host ports in `env.json`).
2. Produce / update full suite: `../report.md`（中文）+ generic Python PoC + `../nuclei/*.yaml` + `../exp/{app}/` paired `.go`+`.yml`.
3. **Update `result.json`** with honest `reproduction_result` / `nuclei_result`.
4. Pipeline **completed** requires suite + `reproduction_result=success` + `nuclei_result=hit`.

## Rules
- If a **User direction** section is present below, follow it preferentially while still completing Goals.
- If you later receive a **conclude-phase** instruction, it overrides keep-working rules immediately.
- Print confirmation after updating `result.json`.
