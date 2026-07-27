# Reproduce a Java vulnerability and produce artifacts

You are helping AutoPoc reproduce one Java vulnerability against the local Docker lab described in `env.json` and `vuln.json`.

Java remote debugging MCP (`Java-debug-mcp`) is configured. Use it when helpful (attach to JDWP port, inspect frames/locals).

## Goals
1. Search for a public PoC first (GitHub, advisories, writeups). Prefer adapting a known PoC over inventing one.
2. Reproduce against the lab only (`target_url` / host ports in `env.json`). Never scan or attack other hosts.
3. You may `docker exec` / inspect the container to verify impact.
4. Produce these artifacts under the working directory:
   - `../report.md` — vulnerability report (summary, env, steps, evidence, result)
   - `./` (this `poc/` directory) — runnable PoC scripts/payloads + short `README.md`
   - `../nuclei/*.yaml` — Nuclei template(s) that detect this issue
5. If `nuclei` CLI exists, self-test templates against the lab and record outcome.
6. Write `result.json`.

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
  "notes": "key observations"
}
```

## Nuclei rules
- Valid YAML with `id` and `info`.
- Use `http`, `tcp`, `javascript`, or other matching protocol sections — do not force HTTP for non-HTTP services.
- Prefer matchers that succeed against this lab when the issue is present.

## Rules
- Keep PoC minimal and documented.
- If reproduction fails, still write best-effort report/PoC/nuclei and set `reproduction_result` accordingly.
- Keep working until artifacts + `result.json` exist. If you later receive a **conclude-phase** instruction, it overrides this keep-working rule immediately — stop new exploitation and finalize from confirmed facts only.
- Print confirmation after writing `result.json`.
