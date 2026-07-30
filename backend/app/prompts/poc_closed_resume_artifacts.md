# Resume closed-source PoC — missing artifacts

Continue an interrupted closed-source PoC session (`vuln.json` / `env.json`).

## Constraints (unchanged)
- External `target_url` only; **no** Docker / shell / debug MCP.
- Read `./docs/` or `../../../docs/` when helpful.
- If `failure_reason.md` exists, address it preferentially.

## Focus: artifacts
Finish the full suite on disk:
- `../report.md`（中文）
- generic Python PoC + Chinese README
- `../nuclei/*.yaml`
- `../exp/{app}/` paired `.go`+`.yml`
- honest `result.json`

Completed requires suite + `reproduction_result=success` + `nuclei_result=hit`.

If a **User direction** section is present, follow it preferentially.
