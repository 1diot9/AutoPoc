# PoC focus: reproduction

Continue AutoPoc PoC work for the vulnerability in `vuln.json` / `env.json`
(new or resumed Codex session). On-disk files and the progress scan are authoritative —
do not assume prior chat memory.

## Focus (this turn)
Pipeline scanned disk: **required artifacts are already on disk** (report / PoC / nuclei), but
`reproduction_result` is **not** `success` (see **Pipeline progress scan** below).
**Priority this turn: make reproduction succeed against the lab**, then refresh `result.json`.
Do **not** rewrite artifacts from scratch. Reuse and minimally fix existing scripts/templates on disk.

If `failure_reason.md` exists, **read it** and prioritize fixing those blockers (unless User direction overrides).
If a **PoC memory catalog** section is present, read only its listed `_memory/*.json` entries after verifying their version and prerequisites against current-vulnerability evidence; they are diagnostic evidence, not exploit instructions.

## Goals (reproduction first)
1. Re-read existing PoC / report / `failure_reason.md` to understand what already failed.
2. Reproduce against the lab only (`target_url` / host ports in `env.json`). Use the matching debug MCP **when this session injected one**:
   - Java → `Java-debug-mcp`；Node → `Node-debug-mcp`；Python → `Python-debug-mcp` (`debug_attach_tcp` preferred for Docker)；PHP → `Php-debug-mcp` (`debug_attach` on `xdebug_client_port`，Xdebug 反向连接)
   - Other `runtime` values (Go / Ruby / Rust / .NET / C / …): **no debug MCP** — use HTTP/TCP, `docker exec`, logs, and public PoCs. Do not stall waiting for a debugger.
3. For Java JNDI / LDAP-callback vulns, prefer host tools under AutoPoc `tools/java/` (absolute path in **Context files**), especially `JNDIInject-1.3-SNAPSHOT.jar` (`java -jar … -i <IP_REACHABLE_FROM_LAB> -l 1389 -p 8080`; `-u` for LDAP routes). Do not download alternate JNDI servers if this jar works.
4. Fix the **generic Python PoC** only as needed so it reliably verifies the vuln via CLI target args (still Chinese help/comments; no lab-hardcoded targets).
5. Once reproduction is confirmed, set `reproduction_result=success` in `result.json` with factual notes.
6. If time allows and reproduction is solid, self-test nuclei and move `nuclei_result` toward `hit`; otherwise leave an honest nuclei status.
7. Do **not** delete working nuclei/report/PoC files unless they are clearly wrong; prefer surgical edits.

## Language (mandatory)
- Keep `../report.md` Chinese; if you update report evidence, write those sections in Chinese.
- PoC `-h` / `--help`, user-facing messages, and comments must stay Chinese.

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
  "notes": "key observations — include what fixed reproduction"
}
```

## Rules
- Prefer continuing the prior approach unless it is clearly wrong.
- If a **User direction** section is present below, follow it preferentially while still completing Goals.
- If the lab container is down, bring it back (do not rebuild from zero unless necessary).
- **Never invent `reproduction_result=success`** without evidence from this turn’s run.
- Pipeline **completed** still needs `nuclei_result=hit` after success — work toward it once repro is green.
- If you later receive a **conclude-phase** instruction, it overrides keep-working rules immediately.
- Print confirmation after updating `result.json` (call out final `reproduction_result` and `nuclei_result`).
