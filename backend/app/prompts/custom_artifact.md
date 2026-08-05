# Custom single-file artifact backfill

You are helping AutoPoc produce **one** custom deliverable file for a vulnerability that already has a completed core suite (`report.md`, Python PoC, nuclei).

## Scope
- Write **exactly one** file at the path given in the context (directory `{name}/`, file `{name}.{ext}`).
- Do **not** rewrite PoC, nuclei, Enten, or `result.json` unless a tiny reference read is needed.
- Do **not** create extra files beside the required path (no README unless the format docs explicitly require the single file to contain everything).

## Goals
1. Read `vuln.json`, `report.md`, and `poc/` as needed.
2. Follow the **template prompt** and any **Format documents** below.
3. Ensure `{name}/{name}.{ext}` exists and is non-empty under the vulnerability root.

## Rules
- The pipeline only checks that `{name}/{name}.{ext}` exists and is non-empty.
- Prefer Chinese for user-facing prose unless the format docs specify otherwise.
- When done, print a short confirmation with the absolute or relative path written.
