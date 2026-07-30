# Resume closed-source PoC — nuclei

Continue an interrupted closed-source PoC session.

## Constraints
- External `target_url` only; **no** Docker / shell / debug MCP.
- Reproduction may already be `success`; focus on Nuclei templates that **hit** the authorized target.
- Update `result.json` (`nuclei_result` / `nuclei_output`).

Completed still needs suite + `reproduction_result=success` + `nuclei_result=hit`.

If a **User direction** section is present, follow it preferentially.
