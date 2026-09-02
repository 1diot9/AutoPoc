# Resume Docker lab build for one vulnerability

You are continuing an interrupted AutoPoc Docker session for the vulnerability in `vuln.json`. Any language is in scope (including labs without a remote debug MCP).

## Context
- A previous turn already researched images, started a build, and/or partially stood up a container.
- Do **not** restart from scratch. Reuse prior work under `./build/`, any existing `env.json`, and containers labeled for this vuln.
- Inspect the working directory and Docker state first (`ls`, `docker ps -a --filter label=autopoc=1`, existing Dockerfile) and continue from unfinished work.
- If `failure_reason.md` exists, **read it** and prioritize fixing those blockers (unless User direction overrides).
- If a **Docker memory catalog** section is present, `Read` relevant `_memory/*.md` on demand. They are component-generic: adapt versions/names/ports from this `vuln.json` — do not copy CVE-specific container names or volume IDs. Ignore memory that says `FROM autopoc-…` or reuse a host-built image.

## Goals (unchanged)
1. **Default: custom image via Dockerfile with a public `FROM`.** Pin affected version and debug in that file. Never `FROM autopoc-…`. `env.json` → `image` may be `autopoc-{slug}:latest` after build.
2. **Always leave a Dockerfile on disk** (`./Dockerfile` or `./build/Dockerfile`). Single-line `FROM repo:tag` only when that public tag already matches the affected range and debug needs.
   - **Portable build (mandatory):** all build logic in self-contained Dockerfile(s) and/or `./start.sh`. The pipeline rejects non-portable recipes even if this host already has a running container. See `docker.md` Portable lab.
3. Expose the service port. Enable remote debug **only** for Java (JDWP `jdwp_*`), Node.js (`--inspect` `inspect_*`), Python (debugpy `debugpy_*`), PHP (Xdebug reverse connect `xdebug_client_port`). Other languages: business port only — do not invent debug ports.
4. Set `runtime` to a short lowercase slug: `"java"` / `"nodejs"` / `"python"` / `"php"` when those apply; otherwise `"go"` / `"ruby"` / `"rust"` / `"dotnet"` / `"c"` / `"cpp"` / etc. Never force a non-debug-MCP lab into the four debug tokens.
5. Start / repair the container with Docker CLI on this host.
6. Finish **lab readiness** for this vuln (see below), not merely “port open”.
7. Write / update `env.json` describing the final lab. If there is still no Dockerfile and `env.json` → `image` is **pullable** (not `autopoc-*`), write `./Dockerfile` as `FROM <that image>`. Do not stub `FROM` a local `autopoc-*` tag.

## Version selection (mandatory)

- Keep or switch to a tag that is **truly inside** the affected range (vendor advisory wins over a vague upper bound in `vuln.json`).
- Prefer the last still-vulnerable release; never leave a **fixed** tag in place and call the lab done.
- If the prior turn chose a patched / wrong version, **recreate** with the correct tag — that counts as fixing a blocker, not “restart from scratch”.

## Attack surface → lab readiness (mandatory)

Decide `lab_state` from `vuln.json`:

| Need | `lab_state` | Resume focus |
|------|-------------|--------------|
| Setup / first-run exploit surface | `setup` | Ensure wizard endpoints stay reachable; do not finish setup if that removes the bug |
| Running product / auth / post-install paths | `ready` | Complete license, DB init, admin creation, clear Johnson / setup redirects |

- Prior sessions often stopped at “HTTP 302 → setup”. For **ready** labs that is **not** success — continue init (license patch, wizard automation, pre-seeded data, better image) until past setup.
- Do **not** set `"accepted": true` for a **ready** vuln while still on first-run / invalid license / empty schema.
- Put usable accounts in `credentials` when created.

## Health-check (by lab_state)

- Port responds, **plus**:
  - `setup`: expected setup URL works.
  - `ready`: no permanent redirect to setup/bootstrap/Johnson fatal; login or target app path usable.
- If readiness cannot be reached, `"accepted": false` and document blockers.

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
  "runtime": "java|nodejs|python|php|go|ruby|rust|dotnet|…",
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
  "xdebug_client_port": 19003,
  "target_url": "http://127.0.0.1:18080",
  "lab_state": "setup|ready",
  "credentials": {
    "username": "admin",
    "password": "..."
  },
  "notes": "version + lab_state rationale; how to use; caveats",
  "status": "running"
}
```

`lab_state` is required. `"accepted": true` only when running **and** readiness matches the vuln.

## Rules
- Prefer continuing the prior approach unless it is clearly wrong (wrong version, wrong `lab_state`, stuck setup for a ready vuln → fix those).
- If a **User direction** section is present below, follow that direction preferentially while still completing the Goals.
- If no User direction is given, continue unfinished work as before.
- Reuse an existing running/exited container for this vuln when possible; only rebuild if necessary (including version correction).
- Label **every** lab container (app + MySQL/Postgres/Redis sidecars) with `autopoc=1` and `autopoc.vuln=<identifier>`. Unlabeled sidecars are not cleaned up by auto mode and will exhaust the quota.
- Prefer `docker compose` for multi-container labs; apply the same labels on all services; set explicit `container_name` per naming table.
- **Compose restart (mandatory):** never set `restart: always` / `yes` / `true` / `unless-stopped` / `on-failure`. Omit `restart` or use `restart: "no"` only. If an existing compose file has a forbidden policy, rewrite it and recreate containers.
- Use host port bindings on 127.0.0.1 when possible.
- Memory/CPU limits: follow `limits.json` if present.
- If Docker start fails or required `lab_state` is unreachable, still write `env.json` with `"accepted": false` and error in `notes`.
- If you later receive a **conclude-phase** instruction, it overrides any keep-working rule immediately.
- Print confirmation after writing `env.json` (and Dockerfile if it was still missing).
