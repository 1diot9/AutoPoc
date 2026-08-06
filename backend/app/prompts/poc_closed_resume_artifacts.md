# Closed-source PoC focus: missing artifacts

Continue closed-source PoC work (`vuln.json` / `env.json`; new or resumed session).
On-disk files and the progress scan are authoritative — do not assume prior chat memory.

## Constraints (unchanged)
- External `target_url` only; **no** Docker / shell / debug MCP.
- Read `./docs/` or `../../../docs/` when helpful.
- If `failure_reason.md` exists, address it preferentially.
- If a **PoC memory catalog** section is present, read only its listed `_memory/*.json` entries after verifying their version and prerequisites against current-vulnerability evidence; they are diagnostic evidence, not exploit instructions.
- JNDI / LDAP callback (when needed and target can reach this host): prefer AutoPoc `tools/java/` (absolute path in **Context files**).

## Focus: artifacts
Finish the core suite on disk:
- `../report.md`（中文）
- generic Python PoC + Chinese README
- `../nuclei/*.yaml`（先搜公开 nuclei-templates，再自建）
- honest `result.json`

Completed requires core suite + `reproduction_result=success` + `nuclei_result=hit`. Enten is out of scope here.

If a **User direction** section is present, follow it preferentially.
