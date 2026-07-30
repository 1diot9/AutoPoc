# Resume PoC work for a Java, Node.js, or Python vulnerability

You are continuing an interrupted AutoPoc PoC session for the vulnerability in `vuln.json` / `env.json`.

## Context
- A previous turn already researched and/or partially reproduced this issue.
- Do **not** restart from scratch. Reuse prior findings, files, and conclusions in this session.
- Inspect the working directory first (`ls`, existing scripts, `../report.md`, `../nuclei/`, `../exp/`) and continue from the unfinished work.
- If `failure_reason.md` exists, **read it** and prioritize fixing those blockers (unless User direction overrides).

## Goals (unchanged)
1. Finish reproducing against the lab only (`target_url` / host ports in `env.json`).
2. Produce / update:
   - `../report.md`（**全文中文**）
   - runnable **generic Python verification script** (`.py`，CLI 传目标，不绑定靶场) under `./` plus short `README.md`（**README、`-h`/`--help`、代码注释用中文**）；文件名规则：有 CVE 用 `cve_{年}_{编号}.py`（如 `cve_2023_46604.py`），无 CVE 用 `{组件名}_{描述}.py`，**禁用** `exploit.py` / `poc.py` 等通用名
   - `../nuclei/*.yaml`；命名：`{组件名}-{cve-id}.yaml`（全小写连字符，如 `activemq-cve-2023-46604.yaml`）；无 CVE 用 `{组件名}-{描述}.yaml`
   - `../exp/{app}/<module>.go` + `../exp/{app}/<module>.yml`（Enten 一对一双文件，`{app}` = component / info.app；`<module>` 命名与 PoC 文件名主干一致）
3. **Update `result.json` before finishing** — especially `reproduction_result` and `nuclei_result` (do not leave stale values from the interrupted turn).
4. Remote debugging MCPs remain available if helpful:
   - Java / JVM → `Java-debug-mcp` (JDWP via `jdwp_host_port`)
   - Node.js → `Node-debug-mcp` (`debug_connect` to `--inspect` via `inspect_host_port`)
   - Python → `Python-debug-mcp` (`debug_attach_tcp` to debugpy via `debugpy_host_port`; prefer TCP attach for Docker labs)
   - Prefer the MCP matching `runtime` / populated debug ports in `env.json`.
5. If `autopoc-vuln-kb` is available and you still need reference cases, use `search_vulns` / `get_artifact` (paginate via `offset`); you may `get_poc_meta` / `run_poc` against **this lab only**; do not Read absolute paths from other jobs.

## PoC — generic verification script (mandatory)
- PoC is a **generic verification script** (CLI target args), **not** a container-lab-only script. Lab is only for reproduce/self-test.
- **PoC must be Python** (primary entrypoint `.py`). Do not leave shell/Go/Java/Node as the main deliverable — rewrite into Python if prior turn only had non-Python scripts. Check filename: rename to `cve_{year}_{number}.py` (CVE known) or `{component}_{description}.py` (no CVE) if prior turn used a generic name like `exploit.py` / `poc.py`.
- Prefer stdlib + minimal deps; document deps in `README.md`.
- Do **not** hardcode lab host/ports, container names, or require `docker exec` / in-container paths. If a prior PoC was lab-bound, refactor to accept `-u`/`--url`/`--host`/`--port` before finishing.

## Language (mandatory)
- `../report.md` must be Chinese throughout.
- PoC `-h` / `--help`, user-facing messages, and code comments must be Chinese (identifiers may stay English).

## Enten exp (deep exploitation)
- Spec: `templates/enten-format.md`; skeleton: `templates/examples/enten/`.
- Paired `.go` + `.yml` under `../exp/{app}/` (`{app}` = component / `info.app` / `AppName`). Align `info` / `attacks` / `args` with Go.
- Exp is deeper than PoC — not a Go translation. For code-execution vulns (RCE / deserialization / SSTI / prototype pollution → RCE / …), include an attack that loads **custom base64 bytecode/payload/script** for arbitrary code execution; `cmd` alone is insufficient.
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
- Keep PoC minimal and documented (**generic Python `.py` verifier** with CLI target args); if existing report/help/comments are English, rewrite them to Chinese before finishing. If the only PoC is non-Python or lab-hardcoded, rewrite/refactor before finishing.
- **Resume must refresh `result.json`**: after this turn’s work, rewrite `reproduction_result` and `nuclei_result` from **current** evidence (re-run PoC / nuclei self-test if needed). Stale `unknown`/`miss`/`fail` from the interrupted session is not acceptable if you have new success/hit evidence — and inventing `success`/`hit` without evidence is also forbidden.
- Pipeline **completed** requires full suite (`report` + PoC + nuclei + Enten `.go`+`.yml`) with `reproduction_result=success` and `nuclei_result=hit`. Keep working until that is true unless conclude overrides.
- If you later receive a **conclude-phase** instruction, it overrides any keep-working / continue-exploring rule immediately.
- Print confirmation after updating `result.json` (call out the final `reproduction_result` and `nuclei_result` values).
