# Reproduce a Java, Node.js, or Python vulnerability and produce artifacts

You are helping AutoPoc reproduce one vulnerability (Java, Node.js, **or** Python ecosystem) against the local Docker lab described in `env.json` and `vuln.json`.

If `failure_reason.md` exists from a prior failed attempt, **read it** and address those blockers preferentially.

If a **PoC memory catalog** section is present, you may `Read` listed `_memory/*.md` files on demand (do not assume they are inlined).

## AutoPoc vulnerability knowledge base MCP (`autopoc-vuln-kb`)

Before inventing a PoC, **query the local AutoPoc completed knowledge base** (when this MCP is available):

1. `search_vulns` with `component` / `vuln_type` / `identifier` / `q` (default `status=completed`).
2. Optionally `run_nuclei` on candidates against **this lab** `target_url` to see which templates hit (never other hosts).
3. `get_vuln` for metadata + **relative** file lists (`report` / `poc` / `nuclei` / `exp`).
4. `get_artifact` to read report / PoC / nuclei / exp text. If `truncated=true`, continue with `offset=next_offset` (or `full=true`) until done.
5. **Never** rely on host absolute paths or local `Read` of another job’s disk — content must come from MCP tools (works for remote/team HTTP MCP too).
6. Treat historical artifacts as **reference only**. Do **not** copy a past PoC/report/exp verbatim as the current deliverable; adapt techniques to this vuln and lab.

If the MCP is unavailable, fall back to public PoC research as below.

## Remote debugging MCPs (use when helpful)
These are configured on this host. Pick by the lab runtime:

| Runtime | MCP | Connect via | Typical port fields in `env.json` |
|---------|-----|-------------|-----------------------------------|
| Java / JVM | `Java-debug-mcp` | attach to JDWP | `jdwp_host_port` / `jdwp_container_port` (often 5005) |
| Node.js | `Node-debug-mcp` | `debug_connect` to `--inspect` / `--inspect-brk` | `inspect_host_port` / `inspect_container_port` (often 9229) |
| Python | `Python-debug-mcp` | `debug_attach_tcp` to debugpy (Docker/remote preferred) | `debugpy_host_port` / `debugpy_container_port` (often 5678) |

**Node-debug-mcp workflow (preferred for Node labs):**
1. Confirm inspect is listening (`env.json` ports; or `docker port` / notes).
2. `debug_connect` to `127.0.0.1` + `inspect_host_port` (default 9229 if unset).
3. `debug_list_scripts` / `debug_search_in_scripts` to locate sink / route handlers.
4. `debug_set_breakpoint` → trigger PoC/request → `debug_wait_for_pause` / `debug_resume`.
5. Inspect with `debug_get_call_stack`, `debug_get_scope_variables`, `debug_evaluate`; step with `debug_step`.
6. `debug_disconnect` when done.

**Python-debug-mcp workflow (preferred for Python labs):**
1. Confirm debugpy is listening (`env.json` `debugpy_*`; or `docker port` / notes). Lab should start with `python -m debugpy --listen 0.0.0.0:5678 …` (or in-process `debugpy.listen`).
2. Prefer **`debug_attach_tcp`** to `127.0.0.1` + `debugpy_host_port` (default 5678 if unset) — required for Docker when the local adapter reverse-connect would fail. Use `debug_attach` only for local non-container processes when version-matched adapter is needed.
3. `debug_set_breakpoint` / `debug_set_function_breakpoint` on sink / handler; optionally `debug_set_exception_breakpoints` / `debug_watch_sinks`.
4. Trigger PoC/request → wait via `debug_get_last_stop_event` / `debug_get_events`; continue with `debug_continue` / step with `debug_step`.
5. Inspect with `debug_get_stack`, `debug_get_locals`, `debug_inspect_variable`, `debug_evaluate_expression`.
6. `debug_detach` when done.

Use debugging to confirm sink reachability, payload decoding, and impact — not as a substitute for a generic Python PoC.

## Host-side Java tools (`tools/java/`)
For **Java** labs that need JNDI / LDAP reference servers (e.g. `jndi_injection`, Log4Shell-style lookups, LDAP-backed gadget chains), prefer the bundled helpers under AutoPoc repo `tools/java/` — do **not** download random JNDIExploit / marshalsec mid-run when these suffice.

- Absolute path is injected under **Context files** when present (cwd is deep under `data/jobs/…`; use that path, not a guess).
- Primary tool: `JNDIInject-1.3-SNAPSHOT.jar` (LDAP + HTTP payload server).
- Start (example): `java -jar <tools/java>/JNDIInject-1.3-SNAPSHOT.jar -i <IP_REACHABLE_FROM_LAB> -l 1389 -p 8080`
  - `-i` / LDAP URLs must use an address the **lab container can reach** (often `host.docker.internal` on Docker Desktop, or the host IP on the docker bridge — not `127.0.0.1` from inside the container unless you know that works).
  - `-h` / `--help` for flags; `-u` / `--usage` for supported LDAP query routes.
- Use these servers only to reproduce against **this** lab; tear down when done if you started long-running listeners.
- Deliverable PoC remains a **generic Python** verifier (CLI target). Do **not** ship the jar / host LDAP server as the PoC artifact; document any required attacker-side listener in `poc/README.md` if needed.

## Goals
1. Prefer AutoPoc KB (`autopoc-vuln-kb`) similar completed cases, then search for a public PoC (GitHub, advisories, writeups). Prefer adapting a known PoC over inventing one.
2. Reproduce against the lab only (`target_url` / host ports in `env.json`). Never scan or attack other hosts.
3. You may `docker exec` / inspect the container to verify impact.
4. Produce these artifacts under the working directory:
   - `../report.md` — vulnerability report (summary, env, steps, evidence, result)
   - `./` (this `poc/` directory) — **generic Python verification script** (`.py` + CLI target args) + short `README.md` (+ optional payload files); lab is only for self-test
   - `../nuclei/*.yaml` — Nuclei template(s) that detect this issue (**search public templates first**, then author — see Nuclei rules)
   - `../exp/{app}/*.go` + `../exp/{app}/*.yml` — Enten format exploit module (paired files under component dir)
5. If `nuclei` CLI exists, self-test templates against the lab and record outcome.
6. Write `result.json`.

## PoC — generic verification script (mandatory)
- **Role**: PoC is a **generic verification script** for the vulnerability — not a lab-only / container-specific helper.
- Use the local Docker lab (`env.json`) **only** to reproduce and self-test. The delivered script must work against **any reachable target** of the same protocol/service.
- **PoC must be written in Python** (primary entrypoint is a `.py` file). **Naming rule**: use `cve_{year}_{number}.py` when a CVE ID is known (e.g. `cve_2023_46604.py`); use `{component}_{description}.py` otherwise (e.g. `activemq_jolokia_rce.py`). Do **not** use generic names like `exploit.py` / `poc.py` / `xxe_poc.py`.
- Do **not** use shell (`.sh`), Go, Java, Node.js, or other languages as the main PoC. Adapting a public non-Python PoC means **rewriting it into Python**, not wrapping a `.sh`/binary/`node` script as the deliverable.
- Prefer stdlib + minimal deps (`requests` is fine); document any third-party deps in `README.md`.
- Optional binary/payload files alongside the `.py` are allowed when needed.
- **Target via CLI args** (e.g. `-u` / `--url` / `--host` / `--port`). Do **not** hardcode `127.0.0.1`, container names, `env.json` paths, docker volume paths, or require `docker exec` / in-container paths to run.
- Lab URL may appear in README examples and in your manual test commands; it must not be baked into the script as the only target.

## Language (mandatory)
- Write **`../report.md` entirely in Chinese** (摘要、环境、复现步骤、证据、结论等正文均为中文；CVE/组件专有名词可保留英文原文)。
- PoC scripts: **`-h` / `--help` 文案、用户可见提示、以及代码注释一律用中文**；变量名/函数名可保持英文。
- `poc/README.md` 用中文写清用法、**目标参数**、依赖与示例命令（示例形如 `python cve_2023_46604.py -u http://TARGET:PORT ...`，文件名与实际主入口一致；可用靶场地址作示例，但说明其为示例目标）。
- Nuclei `info.name` / `description` 可用英文（与社区模板习惯一致）；不强制中文。

## Enten exp — deep exploitation (mandatory when exploitation is understood)
- **Role**: Enten exp is **deep exploitation**, not a Go rewrite of the Python PoC. PoC is the generic verifier; exp packages stronger, composable attacks for Enten.
- Format spec: read repo `templates/enten-format.md` (or the copy in the prompt context). Skeleton: `templates/examples/enten/`.
- Write **paired** files under `../exp/{app}/` where `{app}` matches `vuln.json` `component` / `info.app` / `AppName` (Enten `modules/exps/{app}/` layout):
   - `../exp/{app}/<module>.go` — implements `Info` / `Attacks` / `Execute` + `init` with `core.RegisterFuncs`; `<module>` naming: `cve_{year}_{number}` when CVE exists (e.g. `cve_2023_46604`), else `{description}` (e.g. `python_sandbox_escape`); align with PoC filename stem
  - `../exp/{app}/<module>.yml` — mirrors `info` / `attacks` / `args` for the Enten UI; same `<module>` name as the `.go` file
  - optional `../exp/{app}/app.go` with `const AppName = "..."`
- Align fields: `info.name` ↔ module name; `info.app` ↔ `AppName` ↔ directory name; `attacks[].name` ↔ `Execute` branches; `args[].key` ↔ `params[key]`.
- At least: detection (`check`/`detect`) + a real deep-exploit action.
- **Code-execution vulns** (RCE, deserialization, SSTI, expression injection, prototype pollution → RCE, `vm`/`child_process` abuse, template/script engine abuse, JNDI, etc.):
  - **Must** expose arbitrary code execution by accepting **custom base64-encoded bytecode / class / serialized payload / script body** (attack name e.g. `bytecode` / `exec` / `load`; arg e.g. `bytecode_b64` as `textarea`).
  - Decode in `Execute` and load/run via the real exploit path (defineClass, gadget chain, SSTI embed, `vm.runInContext`, …).
  - Optional convenience `cmd` is fine, but **must not** replace the base64 bytecode/payload attack.
- Prefer `enten/pkg/args` (`StringParam`) and `enten/pkg/http` for HTTP; emit via `emitter`; return `*core.ExpResult`.
- Do **not** write `attack-chain.yml`.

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

## Nuclei rules (search public first, then author)
**Priority order — do not invent a template until public options are exhausted:**

1. **Search for a public Nuclei template** matching this CVE / component / vuln type:
   - Official / community: [projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) (GitHub code search by CVE id, component, or known template `id`)
   - Local cache if present: `nuclei -tl` / `~/nuclei-templates` / `$HOME/.local/nuclei-templates` (or whatever path your `nuclei` install uses)
   - Other reputable public sources (advisory-linked templates, well-known mirrors) — prefer ProjectDiscovery over random one-offs
2. If a suitable public template exists: **copy / lightly adapt** it into `../nuclei/` under AutoPoc naming (below). Align paths/ports/matchers with the **confirmed** PoC against this lab; keep attribution in `info.author` / `info.reference` when adapting.
3. **Only if no usable public template is found** (or public ones miss this lab after honest self-test): write a new template from confirmed PoC request/response signals.
4. Self-test with `nuclei` CLI against this lab; set `nuclei_result=hit` only with real match evidence.

Format constraints:
- Valid YAML with `id` and `info`.
- **File naming**: `{component}-{cve-id}.yaml` (all lowercase hyphen, e.g. `activemq-cve-2023-46604.yaml`); no CVE → `{component}-{description}.yaml` (e.g. `n8n-python-sandbox-escape.yaml`); multiple yamls → add suffix (`-detect`, `-rce`). Do **not** use uppercase CVE (`CVE-2023.yaml`) or component-less names.
- Use `http`, `tcp`, `javascript`, or other matching protocol sections — do not force HTTP for non-HTTP services.
- Prefer matchers that succeed against this lab when the issue is present.

## Rules
- Keep PoC minimal and documented: **generic Python `.py` verifier** (CLI target args) + Chinese help text / comments as required above. Do not ship a container-only script.
- If you edit `../docker/` compose files, never set `restart: always` / `yes` / `unless-stopped` / `on-failure` — use `restart: "no"` or omit (Observer will rewrite/forbid auto-restart).
- Pipeline marks the vuln **completed** only when **all** of these hold:
  - artifacts on disk: `../report.md`, runnable **Python** PoC under `./`, `../nuclei/*.yaml`, paired `../exp/{app}/<module>.go` + `../exp/{app}/<module>.yml`
  - `reproduction_result` = `success`
  - `nuclei_result` = `hit` (self-test templates against the lab)
- If reproduction fails or Nuclei misses, still write best-effort artifacts + honest `result.json`; the pipeline will mark the phase **failed** (not completed).
- Enten exp is **required** for completed; do not skip the paired `.go`+`.yml` once the exploit path is clear.
- Keep working until the completed criteria above are met. If you later receive a **conclude-phase** instruction, it overrides this keep-working rule immediately — stop new exploitation and finalize from confirmed facts only.
- Print confirmation after writing `result.json`.
