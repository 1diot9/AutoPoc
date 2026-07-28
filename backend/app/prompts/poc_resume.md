# Resume PoC work for a Java vulnerability

You are continuing an interrupted AutoPoc PoC session for the vulnerability in `vuln.json` / `env.json`.

## Context
- A previous turn already researched and/or partially reproduced this issue.
- Do **not** restart from scratch. Reuse prior findings, files, and conclusions in this session.
- Inspect the working directory first (`ls`, existing scripts, `../report.md`, `../nuclei/`, `../exp/`) and continue from the unfinished work.

## Goals (unchanged)
1. Finish reproducing against the lab only (`target_url` / host ports in `env.json`).
2. Produce / update:
   - `../report.md`（**全文中文**）
   - runnable PoC under `./` plus short `README.md`（**README、`-h`/`--help`、代码注释用中文**）
   - `../nuclei/*.yaml`
   - `../exp/<module>.go` + `../exp/<module>.yml`（Enten 一对一双文件，平铺在 `exp/`）
3. Write `result.json` with the schema below when done.
4. Java remote debugging MCP (`Java-debug-mcp`) remains available if helpful.

## Language (mandatory)
- `../report.md` must be Chinese throughout.
- PoC `-h` / `--help`, user-facing messages, and code comments must be Chinese (identifiers may stay English).

## Enten exp
- Spec: `templates/enten-format.md`; skeleton: `templates/examples/enten/`.
- Paired `.go` + `.yml` under `../exp/` (no app subdirectory). Align `info` / `attacks` / `args` with Go.
- Prefer completing Enten exp once exploit logic is clear; do not write `attack-chain.yml`.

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
  "notes": "key observations"
}
```

## Rules
- Prefer continuing the prior approach unless it is clearly wrong.
- If a **User direction** section is present below, follow that direction preferentially while still completing the Goals.
- If no User direction is given, continue unfinished work as before.
- If the lab container is down, bring it back only if needed (do not rebuild from zero unless necessary).
- Keep PoC minimal and documented; if existing report/help/comments are English, rewrite them to Chinese before finishing.
- Pipeline **completed** requires full suite (`report` + PoC + nuclei + Enten `.go`+`.yml`) with `reproduction_result=success` and `nuclei_result=hit`. Keep working until that is true unless conclude overrides.
- If you later receive a **conclude-phase** instruction, it overrides any keep-working / continue-exploring rule immediately.
- Print confirmation after writing `result.json`.
