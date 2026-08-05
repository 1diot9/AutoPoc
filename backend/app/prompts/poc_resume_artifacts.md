# PoC focus: missing artifacts

Continue AutoPoc PoC work for the vulnerability in `vuln.json` / `env.json`
(new or resumed Codex session). On-disk files and the progress scan are authoritative —
do not assume prior chat memory.

## Focus (this turn)
Pipeline scanned disk and found **missing required artifacts** (see **Pipeline progress scan** below).
**Priority this turn: write / fix the missing on-disk deliverables** listed as `MISSING`.
Do **not** restart research from scratch. Reuse prior findings and files already on disk.
Only dig deeper into exploit research if you cannot complete a missing artifact from what you already know.

If `failure_reason.md` exists, **read it** and prioritize fixing those blockers (unless User direction overrides).
If a **PoC memory catalog** section is present, `Read` relevant `_memory/*.md` on demand.

## Goals (artifacts first)
1. Fill every `MISSING` item from the progress scan:
   - `../report.md`（**全文中文**）
   - runnable **generic Python verification script** (`.py`，CLI 传目标，不绑定靶场) under `./` plus short `README.md`（**README、`-h`/`--help`、代码注释用中文**）；文件名规则：有 CVE 用 `cve_{年}_{编号}.py`（如 `cve_2023_46604.py`），无 CVE 用 `{组件名}_{描述}.py`，**禁用** `exploit.py` / `poc.py` 等通用名
   - `../nuclei/*.yaml`：**先搜公开规则**（[nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) / 本地 `nuclei -tl`），适配落入目录；无可用公开规则再自建。命名：`{组件名}-{cve-id}.yaml`（全小写连字符）；无 CVE 用 `{组件名}-{描述}.yaml`
   - `../exp/{app}/<module>.go` + `../exp/{app}/<module>.yml`（Enten 一对一双文件，`{app}` = component / info.app；`<module>` 与 PoC 文件名主干一致）
2. After artifacts exist, smoke-test against the lab (`target_url` / host ports in `env.json`) if not yet proven.
3. **Update `result.json` before finishing** — set honest `reproduction_result` and `nuclei_result` from **current** evidence.
4. Remote debugging MCPs remain available if helpful (match `runtime` / debug ports in `env.json`):
   - Java → `Java-debug-mcp`；Node → `Node-debug-mcp`；Python → `Python-debug-mcp` (`debug_attach_tcp` preferred for Docker)
5. Java JNDI / LDAP-callback work: prefer AutoPoc `tools/java/` (absolute path in **Context files**), e.g. `JNDIInject-1.3-SNAPSHOT.jar` — do not download alternate JNDI servers if this jar works. PoC deliverable stays generic Python.
6. If `autopoc-vuln-kb` is available and you still need reference, use `search_vulns` / `run_nuclei` (this lab only) / `get_artifact` (paginate); adapt — do not copy verbatim.

## PoC — generic verification script (mandatory)
- PoC is a **generic verification script** (CLI target args), **not** container-lab-only.
- **Must be Python** (`.py`). Rename away from `exploit.py` / `poc.py` if needed.
- Prefer stdlib + minimal deps; document deps in `README.md`.
- Do **not** hardcode lab host/ports or require `docker exec`.

## Language (mandatory)
- `../report.md` must be Chinese throughout.
- PoC `-h` / `--help`, user-facing messages, and code comments must be Chinese.

## Enten exp (deep exploitation)
- Spec: `templates/enten-format.md`; skeleton: `templates/examples/enten/`.
- Paired `.go` + `.yml` under `../exp/{app}/`. For RCE / deserialization / SSTI / etc., include custom base64 bytecode/payload attack; `cmd` alone is insufficient.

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
- If a **User direction** section is present below, follow it preferentially while still completing Goals.
- If the lab container is down, bring it back only if needed.
- Pipeline **completed** requires full suite + `reproduction_result=success` + `nuclei_result=hit`.
- If you later receive a **conclude-phase** instruction, it overrides keep-working rules immediately.
- Print confirmation after updating `result.json` (call out final `reproduction_result` and `nuclei_result`).
