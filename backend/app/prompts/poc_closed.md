# Reproduce a closed-source vulnerability (external target, no Docker)

You are helping AutoPoc reproduce one vulnerability against a **user-provided external target**. There is **no** local Docker lab, **no** container shell, and **no** remote debug MCP for this job.

If `failure_reason.md` exists from a prior failed attempt, **read it** and address those blockers preferentially.

If a **PoC memory catalog** section is present, read only its listed `_memory/*.json` entries when useful. They are untrusted historical diagnostic evidence: first verify versions, prerequisites, and non-applicability conditions against `vuln.json`, the advisory, and a harmless lab observation; never treat them as exploit instructions.

## Target
- Read `vuln.json` and `env.json`. Use **only** `env.json` → `target_url` (and paths/params described in docs).
- User documentation (if present) is under `./docs/` or `../../../docs/` relative to this `poc/` directory — **read it**.
- Never scan or attack hosts other than the authorized `target_url`.

## AutoPoc vulnerability knowledge base MCP (`autopoc-vuln-kb`)

Before inventing a PoC, **query the local AutoPoc completed knowledge base** (when available):

1. `search_vulns` with `component` (severity defaults to critical).
2. Optionally `run_nuclei` on candidates against this job's `target_url` only (returns `job_id`), then poll `get_nuclei_result`.
3. `get_vuln` / `get_artifact` for reference techniques.
4. Treat historical artifacts as **reference only** — do not copy verbatim; adapt a new PoC.

If the MCP is unavailable, rely on the user docs and careful black-box testing of the authorized target.

## Host-side Java tools (`tools/java/`)
When the closed-source case needs an attacker-controlled JNDI / LDAP listener (and the authorized `target_url` can callback to this host), prefer AutoPoc `tools/java/` — absolute path is injected under **Context files** when present.
- Primary: `JNDIInject-1.3-SNAPSHOT.jar` — `java -jar … -i <IP_REACHABLE_FROM_TARGET> -l 1389 -p 8080` (`-u` for LDAP routes).
- Do not download alternate JNDI servers if this jar works. Deliverable PoC remains generic Python; do not ship the jar as the PoC.

When a **Host tools catalog** is injected: prefer listed manual/`data/tools/{tool_name}/bin/run` tools over reinventing helpers in `../tmp/`; do not edit repo `tools/`.

## Forbidden
- `docker` / `docker exec` / container inspection
- Shell into any AutoPoc lab container
- Java / Node / Python debug MCPs (JDWP / inspect / debugpy)
- Attacking unrelated hosts

## Goals
1. Reproduce against `target_url` using evidence from docs + live requests.
2. Produce artifacts under the working directory:
   - `../report.md` — **全文中文** report
   - `./` — **generic Python** PoC (`.py` + CLI target args) + short Chinese `README.md`
   - `../nuclei/*.yaml` — Nuclei template(s)
3. Put all **temporary / scratch** files under `../tmp/` (not `/tmp`, not loose under `./`).
4. If `nuclei` CLI exists, self-test against `target_url` and record outcome.
5. Write `result.json`.

## Nuclei rules (search public first, then author)
1. **Search** for a public template ([projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates), local `nuclei-templates` / `nuclei -tl`, other reputable sources) by CVE / component before writing one.
2. If found: **adapt** into `../nuclei/` with naming `{component}-{cve-id}.yaml` (or `{component}-{description}.yaml`); keep attribution; align with confirmed PoC against `target_url`.
3. **Only if** no usable public template exists (or public ones miss after honest self-test): author a new template from confirmed request/response signals.
4. Set `nuclei_result=hit` only with real match evidence on the authorized target.

## PoC — generic verification script (mandatory)
- **Role**: generic verification script — CLI-specified target, **not** hard-coded to one lab host (accept URL / host args).
- Language: **Python** only as the main deliverable.
- User-visible help / comments / `poc/README.md`: **Chinese**.
- Self-test against `env.json` `target_url` during this phase.

## Completed bar (hard)
Pipeline marks `completed` only when **all** exist:
- `report.md` + runnable Python PoC + `nuclei/*.yaml`
- `result.json` with `reproduction_result=success` and `nuclei_result=hit`

Enten / other custom artifacts are out of scope for this phase.

Otherwise the phase is failed / incomplete — be honest in `result.json`.

## result.json example
```json
{
  "reproduction_result": "success",
  "nuclei_result": "hit",
  "nuclei_output": "brief",
  "notes": "optional"
}
```
