# Resume closed-source vulnerability analysis

Continue analyzing user docs for a closed-source AutoPoc job.

## Context
- Prior turn may have partially written `vulnerabilities.json`.
- Read `input.json`, `../docs/`, and `known_vulnerabilities.json` if present.
- Do **not** restart from scratch; refine and complete the list.

## Goals
1. Finalize `vulnerabilities.json` with **new** distinct issues only (not already catalogued).
2. No formal `identifier` — use `aliases` for candidate names.
3. Same schema / `vuln_type` / `component` rules as `discover_closed.md`.

## Rules
- If a **User direction** section is present, follow it preferentially.
- If you later receive a **conclude-phase** instruction, stop exploring and finalize the file.
