# Build a minimal Docker lab for one Java, Node.js, or Python vulnerability

You are helping AutoPoc stand up the smallest Docker environment that can reproduce the vulnerability described in `vuln.json` (Java/JVM, Node.js, **or** Python ecosystem).

If `failure_reason.md` exists from a prior failed attempt, **read it** and address those blockers preferentially.

## Goals
1. Prefer an existing public image (vulhub, official old tags, community labs) over building from scratch.
2. If building, keep Dockerfile minimal and place build context under `./build/`.
3. Expose the vulnerable service port and enable **remote debug** when practical:
   - **Java / JVM**: JDWP — `-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005` → fill `jdwp_*` ports.
   - **Node.js**: Inspector — start with `--inspect=0.0.0.0:9229` or `--inspect-brk=0.0.0.0:9229` (e.g. `node --inspect=0.0.0.0:9229 server.js`, or `NODE_OPTIONS=--inspect=0.0.0.0:9229`) → fill `inspect_*` ports. Bind so the host can reach it (map container `9229` to a host port on `127.0.0.1`).
   - **Python**: debugpy — start with `python -m debugpy --listen 0.0.0.0:5678 app.py` (or `import debugpy; debugpy.listen(("0.0.0.0", 5678))` in entrypoint; optional `--wait-for-client` / `wait_for_client()` when attach-before-run helps) → fill `debugpy_*` ports. Map container `5678` to a host port on `127.0.0.1` (prefer host `15678` style; do **not** confuse with a business port that happens to be 5678).
4. Set `runtime` in `env.json` to `"java"`, `"nodejs"`, or `"python"` so the PoC phase picks the matching debug MCP (`Java-debug-mcp` / `Node-debug-mcp` / `Python-debug-mcp`).
5. Start the container with Docker CLI available on this host.
6. Health-check that the service port responds.
7. Write `env.json` describing what you created.

## Container naming (mandatory)

Read `vuln.json` → `naming` and use it **exactly**. Do not invent other styles (`autopoc-110`, `autopoc-n8n-…`, `autopoc-mysql-136`, `autopoc-xxljob-mysql`, etc.).

| Role | Name | Source |
|------|------|--------|
| Main / app | `naming.app` | e.g. `autopoc-cve-2024-42681` |
| Sidecar (DB etc.) | `naming.prefix` + `-` + short service | e.g. `autopoc-cve-2024-42681-mysql` |
| Compose project (`-p`) | `naming.compose_project` | same as `naming.prefix` |

Rules:
- `docker run --name` / compose `container_name:` must match the table above.
- Sidecar `{service}` is a short lowercase role only: `mysql`, `postgres`, `mariadb`, `redis`, `mongo`, … — never put the CVE or vuln id only in the sidecar suffix.
- For compose: set `name: <naming.compose_project>` (or `-p`) **and** explicit `container_name` on every service so replicas do not become `…-n8n-1`.
- Put `naming.app` into `env.json` → `container_name` (the vulnerable app, not the DB).

## env.json schema
```json
{
  "accepted": true,
  "runtime": "java|nodejs|python",
  "image": "repo:tag",
  "container_id": "...",
  "container_name": "autopoc-cve-YYYY-NNNN",
  "host_port": 18080,
  "container_port": 8080,
  "jdwp_host_port": 15005,
  "jdwp_container_port": 5005,
  "inspect_host_port": 19229,
  "inspect_container_port": 9229,
  "debugpy_host_port": 15678,
  "debugpy_container_port": 5678,
  "target_url": "http://127.0.0.1:18080",
  "notes": "how to use / important caveats; mention which debug MCP applies",
  "status": "running"
}
```

Notes on debug ports:
- Java labs: set `jdwp_*`; leave `inspect_*` / `debugpy_*` null/omit.
- Node labs: set `inspect_*`; leave `jdwp_*` / `debugpy_*` null/omit.
- Python labs: set `debugpy_*`; leave `jdwp_*` / `inspect_*` null/omit.
- Always prefer binding debug ports to `127.0.0.1` on the host.
- Business `host_port` / `container_port` must stay separate from debug ports (e.g. n8n may use 5678 as app port — that is **not** debugpy).

## Rules
- If a **User direction** section is present below, follow that direction preferentially while still completing the Goals.
- Label **every** container in the lab — the vulnerable app **and** any sidecars (MySQL, Postgres, Redis, etc.) — with `autopoc=1` and `autopoc.vuln=<identifier>` (exact value from `vuln.json`). Auto mode stops containers by this label; unlabeled DB containers will leak and exhaust the container quota.
- Prefer `docker compose` for multi-container labs; set the same labels on **all** services (compose `labels:`).
- **Compose restart (mandatory):** never set `restart: always` / `yes` / `true` / `unless-stopped` / `on-failure`. Omit `restart` or use `restart: "no"` only. Auto-restart survives `docker stop` across Docker daemon restarts and exhausts the container quota.
- Use host port bindings on 127.0.0.1 when possible.
- Do not attack anything outside this lab.
- Memory/CPU limits: follow `limits.json` if present.
- If Docker start fails, still write `env.json` with `"accepted": false` and error in `notes`.
- Keep working until `env.json` is written. If you later receive a **conclude-phase** instruction, it overrides this keep-working rule immediately — stop new pulls/builds and finalize from confirmed facts only.
- Print confirmation after writing `env.json`.
