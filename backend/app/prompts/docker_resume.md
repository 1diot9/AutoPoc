# Resume Docker lab build for one Java, Node.js, or Python vulnerability

You are continuing an interrupted AutoPoc Docker session for the vulnerability in `vuln.json`.

## Context
- A previous turn already researched images, started a build, and/or partially stood up a container.
- Do **not** restart from scratch. Reuse prior work under `./build/`, any existing `env.json`, and containers labeled for this vuln.
- Inspect the working directory and Docker state first (`ls`, `docker ps -a --filter label=autopoc=1`, existing Dockerfile) and continue from unfinished work.
- If `failure_reason.md` exists, **read it** and prioritize fixing those blockers (unless User direction overrides).

## Goals (unchanged)
1. Prefer an existing public image over rebuilding from scratch.
2. If building, keep Dockerfile minimal under `./build/`.
3. Expose the service port and enable remote debug when practical:
   - Java → JDWP (`jdwp_*`); Node.js → `--inspect` (`inspect_*`); Python → debugpy (`debugpy_*`, container often 5678).
4. Set `runtime` to `"java"`, `"nodejs"`, or `"python"` in `env.json`.
5. Start / repair the container with Docker CLI on this host.
6. Health-check that the service port responds.
7. Write / update `env.json` describing the final lab.

## Container naming (mandatory)

Follow `vuln.json` → `naming` exactly (same rules as a fresh build):

| Role | Name |
|------|------|
| Main / app | `naming.app` (e.g. `autopoc-cve-2024-42681`) |
| Sidecar | `naming.prefix-<service>` (e.g. `autopoc-cve-2024-42681-mysql`) |
| Compose project | `naming.compose_project` |

If an older container uses a non-standard name but is still usable, you may keep it for this resume; **any newly created** container must use `naming.*`. Prefer renaming via recreate when practical. `env.json` → `container_name` must be the app container (`naming.app` when newly created).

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
  "notes": "how to use / important caveats",
  "status": "running"
}
```

## Rules
- Prefer continuing the prior approach unless it is clearly wrong.
- If a **User direction** section is present below, follow that direction preferentially while still completing the Goals.
- If no User direction is given, continue unfinished work as before.
- Reuse an existing running/exited container for this vuln when possible; only rebuild if necessary.
- Label **every** lab container (app + MySQL/Postgres/Redis sidecars) with `autopoc=1` and `autopoc.vuln=<identifier>`. Unlabeled sidecars are not cleaned up by auto mode and will exhaust the quota.
- Prefer `docker compose` for multi-container labs; apply the same labels on all services; set explicit `container_name` per naming table.
- **Compose restart (mandatory):** never set `restart: always` / `yes` / `true` / `unless-stopped` / `on-failure`. Omit `restart` or use `restart: "no"` only. If an existing compose file has a forbidden policy, rewrite it and recreate containers.
- Use host port bindings on 127.0.0.1 when possible.
- Memory/CPU limits: follow `limits.json` if present.
- If Docker start fails, still write `env.json` with `"accepted": false` and error in `notes`.
- If you later receive a **conclude-phase** instruction, it overrides any keep-working rule immediately.
- Print confirmation after writing `env.json`.
