# Build a minimal Docker lab for one vulnerability

You are helping AutoPoc stand up the smallest Docker environment that can reproduce the vulnerability described in `vuln.json`. Any language is in scope (Java/JVM, Node.js, Python, PHP, Go, Ruby, Rust, .NET, C/C++, and similar) as long as the product can run as a containerized network service.

If `failure_reason.md` exists from a prior failed attempt, **read it** and address those blockers preferentially.

If a **Docker memory catalog** section is present, you may `Read` listed `_memory/*.md` files on demand (do not assume they are inlined). Treat them as **component-generic** tips: adapt versions, tags, container names, and ports from **this** `vuln.json` / naming — never copy CVE-specific names or volume IDs from memory. **Ignore** any memory step that says `FROM autopoc-…` or “reuse a host-built image”; that is not portable. Keep the pitfalls (setuptools-scm, memory floor, license), drop the local-tag shortcut.

## Goals
1. **Default: build a custom image from a Dockerfile whose `FROM` is public.** That is how exact affected versions and remote debug survive migration. Knowledge-base export does **not** ship image layers; a new machine re-runs `docker build` / `compose up --build` from `docker/` alone.
   - `FROM` = pullable base only: `python:3.12`, `eclipse-temurin:8`, `node:18`, `vulhub/…`, `ghcr.io/…`, etc. **Never** `FROM autopoc-…` / `FROM autopoc/…` (including another vuln’s local tag).
   - In the **same** file: pin this vuln’s package/product version (`RUN pip/npm/mvn …==<affected>` or `COPY` source + install), enable debug (debugpy / JDWP / `--inspect` / Xdebug), `ENV`, small `COPY` scripts, `CMD`.
   - `docker build -t autopoc-{slug}:latest …` then set `env.json` → `image` to that **output tag**. The tag is a local name after build, **not** a `FROM`.
   - Keep context under `./build/` when the Dockerfile needs extra files (`./build/Dockerfile`). Scratch → `../tmp/` (not `/tmp`).
2. **Single-line public image is the exception**, not the default: only when a Hub/GHCR/vulhub tag is already the last still-vulnerable release **and** you can enable debug without extra layers. Then write `./Dockerfile` as `FROM repo:tag` and set `env.json` → `image` to that **same** pullable tag.
   - **Always** leave a Dockerfile on disk (`./Dockerfile` or `./build/Dockerfile`).
   - **Portable build (mandatory)** — see [Portable lab](#portable-lab--self-contained-build-mandatory).
3. Expose the vulnerable service port. Enable **remote debug only** for runtimes that have a debug MCP:
   - **Java / JVM**: JDWP — `-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005` → fill `jdwp_*` ports.
   - **Node.js**: Inspector — start with `--inspect=0.0.0.0:9229` or `--inspect-brk=0.0.0.0:9229` (e.g. `node --inspect=0.0.0.0:9229 server.js`, or `NODE_OPTIONS=--inspect=0.0.0.0:9229`) → fill `inspect_*` ports. Bind so the host can reach it (map container `9229` to a host port on `127.0.0.1`).
   - **Python**: debugpy — start with `python -m debugpy --listen 0.0.0.0:5678 app.py` (or `import debugpy; debugpy.listen(("0.0.0.0", 5678))` in entrypoint; optional `--wait-for-client` / `wait_for_client()` when attach-before-run helps) → fill `debugpy_*` ports. Map container `5678` to a host port on `127.0.0.1` (prefer host `15678` style; do **not** confuse with a business port that happens to be 5678).
   - **PHP**: Xdebug 3 **reverse connect** (not a published container debug port). Enable `xdebug.mode=debug`, `xdebug.start_with_request=yes`, `xdebug.client_host=host.docker.internal` (Linux: add compose `extra_hosts: ["host.docker.internal:host-gateway"]` if needed), `xdebug.client_port=<host listen port>`. The debugger (`Php-debug-mcp` `debug_attach`) listens on the **host**; pick a free host port (prefer `19003` style if 9003 is busy) and set `xdebug_client_port` to that same number. Do **not** `docker publish` 9003 from the container.
   - **Other languages** (Go, Ruby, Rust, .NET, C/C++, …): do **not** invent JDWP / `--inspect` / debugpy / Xdebug. Expose the business port only. The later PoC phase will **not** inject a debug MCP — reproduction uses HTTP/TCP, `docker exec`, logs, and public PoCs.
4. Set `runtime` in `env.json` to a short lowercase slug:
   - Debug-MCP runtimes (**exact** tokens so PoC injects the matching MCP): `"java"`, `"nodejs"`, `"python"`, `"php"`
   - Others: `"go"`, `"ruby"`, `"rust"`, `"dotnet"`, `"c"`, `"cpp"`, etc. Never force a non-JVM/Node/Python/PHP lab into those four tokens.
5. Start the container with Docker CLI available on this host.
6. Bring the lab to the **correct readiness state** for this vuln (see Lab readiness), then health-check beyond “port is open”.
7. Write `env.json` describing what you created. Confirm a Dockerfile exists (`./Dockerfile` or `./build/Dockerfile`).

## Version selection (mandatory)

- Image tag / build version **must** be inside the affected range from advisory / NVD / `vuln.json` → `affected_versions`.
- Prefer the **last still-vulnerable** tag in that range (e.g. if fixed in `8.3.2`, use `8.3.1` or earlier — never the fixed release).
- Do **not** treat “adjacent / close” or “upper bound string equals this tag” as proof of vulnerability. When `vuln.json` ranges disagree with the vendor advisory, **trust the advisory**.
- Prefer vulhub / community lab images that already match the CVE over inventing a near-miss official tag.

## Attack surface → lab readiness (mandatory)

Read `vuln.json` (title / summary / vuln_type / source) and decide which surface the PoC needs:

| Lab need | When | `lab_state` | Docker must deliver |
|----------|------|-------------|---------------------|
| **Setup-state** | Exploit targets install / bootstrap / first-run / setup wizard endpoints | `setup` | Wizard / setup endpoints reachable; do **not** finish setup if that removes the attack surface |
| **Ready app** | Exploit needs a running product (auth, macros, REST, plugins, post-install pages, etc.) | `ready` | App fully initialized: DB schema OK, license/setup done when required, admin (or needed user) usable, vuln-relevant paths **not** stuck redirecting to setup / Johnson error |

Rules:
- “Container running + HTTP responds” is **not** enough for `lab_state=ready`.
- For **ready** labs: if the product is still on first-run / license / setup wizard / fatal Johnson / empty DB schema, keep working in this phase (patch license, complete wizard, restore known-good data, use a pre-baked image). Do **not** hand an unfinished setup to PoC with `"accepted": true`.
- For **setup** labs: leaving FIRST_RUN is correct; still verify the specific setup endpoints exist (not just `/` → 302).
- Products that commonly need init work for **ready** labs: Atlassian Confluence / Jira (license + wizard + DB), and similar commercial apps. Prefer images or scripts that already bypass or pre-seed license when building **ready** Confluence labs.
- Record lab credentials in `env.json` → `credentials` when you created admin/user accounts.

## Portable lab — self-contained build (mandatory)

Knowledge-base export **does not** ship host-built binaries (`.jar`, `.war`, large archives). The `docker/` tree must be **one-click reproducible** on a fresh machine with only Docker installed (AutoPoc「启动靶场」/ `lab_recreate` runs `docker compose up --build` or `./start.sh`).

### Required pattern (pick one or combine)

**A. Self-contained Dockerfile (the normal path — custom image, public FROM)**
- This **is** “building your own image”. Do it. Do **not** skip a Dockerfile because a sibling lab’s `autopoc-*` image already exists on this host.
- Put **all** compile / download / version pins / debug install inside the Dockerfile: multi-stage, `git clone`, `mvn` / `npm` / `pip` in `RUN`, etc.
- Do **not** rely on `COPY target/*.jar`, `COPY *.war`, or other artifacts that only exist after a **host-side** build outside Docker.
- Small config / scripts (<5 MiB) in the build context are fine.
- **Never** `FROM autopoc-…` / `FROM autopoc/…`. Those tags exist only on the build host. `env.json` → `image` may be `autopoc-{slug}:latest` **after** `docker build`; Dockerfile `FROM` must be a **public** base (or an earlier stage in the **same** file).
- After a successful build, **do not rewrite** the Dockerfile to `FROM autopoc-{slug}` just to add an entrypoint — fold that `COPY`/`CMD` into the original public-FROM recipe.
- **Pipeline gate:** after you finish, AutoPoc statically checks `docker/`. If FROM is a local `autopoc-*` tag, or `COPY` of host `.jar`/`.war` without a multi-stage rebuild, or there is no Dockerfile/compose/`start.sh`, the phase **fails** even if a container is running on this machine. Fix the recipe before `"accepted": true`.

Example (Python library CVE — version + debugpy, still migratable):

```dockerfile
FROM python:3.12
RUN pip install --no-cache-dir "pkg==<affected-version>" debugpy
COPY entrypoint.py /app/entrypoint.py
CMD ["python", "-m", "debugpy", "--listen", "0.0.0.0:5678", "/app/entrypoint.py"]
```

**B. One-click `start.sh` (alternative or supplement)**
- Write `./start.sh` (or `./build/start.sh`) that builds **and** starts the lab in one command.
- Must work from a clean checkout / imported kb zip: `cd docker && bash start.sh`.
- Script must invoke Docker only (`docker compose up -d --build`, or `docker build` + `docker run` with ports/names matching `env.json` / `vuln.json` → `naming`).
- Use `set -euo pipefail`. No bare host `mvn` / `gradle` / `npm` — if compilation is needed, run it **inside** `docker build` (via Dockerfile or `docker build` in the script).
- Mention `start.sh` in `env.json` → `notes`.

**C. Public image only**
- Single-line `FROM repo:tag` when no custom build is needed. `repo:tag` must be **pullable** (Docker Hub / GHCR / vulhub / …), **not** a local `autopoc-*` tag.

### Multi-container labs
- Prefer `docker-compose.yml` under `docker/` (or `docker/build/`) with self-contained `build:` Dockerfiles (pattern A).
- `start.sh` may wrap `docker compose -p <naming.compose_project> up -d --build`.

### Forbidden
- `"accepted": true` while the lab only works because a local `autopoc-*` image or pre-built binaries exist on **this** host but are not reproducible from committed `docker/` files.
- Build steps only in session history / `../tmp/` without writing them into Dockerfile or `start.sh`.
- `COPY` of vendor `.jar` / `.war` without a Dockerfile `RUN` / multi-stage path that recreates them elsewhere.

## Before finishing
- Sanity check: *If only `docker/` were copied to a new machine, would `docker compose up --build` or `bash start.sh` succeed?* If not, fix before `"accepted": true`. The pipeline enforces this (see Portable lab).

## Health-check (by lab_state)

Always confirm the mapped business port responds. Then:

- **`setup`**: confirm setup / bootstrap URL returns the expected wizard (document the path in `notes`).
- **`ready`**: confirm the app is past setup — e.g. root (or a known app path) does **not** permanently redirect to `/bootstrap/`, `/setup/`, or a Johnson fatal page; login or target feature path is usable. If you cannot reach that state, set `"accepted": false`.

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
  "xdebug_client_host": "host.docker.internal",
  "target_url": "http://127.0.0.1:18080",
  "lab_state": "setup|ready",
  "credentials": {
    "username": "admin",
    "password": "..."
  },
  "notes": "version rationale; lab_state rationale; how to use; debug MCP if any (omit for non-debug runtimes); caveats",
  "status": "running"
}
```

Notes:
- `lab_state` is **required**. Match the attack-surface table above.
- `credentials`: include when the lab has usable logins for PoC; omit or null if none (e.g. pure setup-state unauth).
- Set `"accepted": true` only when the container is running **and** `lab_state` matches what this vuln needs (including ready-app init). Otherwise `"accepted": false` with blockers in `notes`.
- Debug ports: only for debug-MCP runtimes — Java → `jdwp_*`; Node → `inspect_*`; Python → `debugpy_*`; PHP → `xdebug_client_port` (+ `xdebug_client_host` for the container); omit the others. Bind Java/Node/Python debug **publish** ports to `127.0.0.1`. PHP Xdebug does **not** use a container-published debug port. Business ports must stay separate from debug ports. For Go/Ruby/Rust/.NET/C/C++/etc., omit all debug-port fields.

## Rules
- If a **User direction** section is present below, follow that direction preferentially while still completing the Goals.
- Label **every** container in the lab — the vulnerable app **and** any sidecars (MySQL, Postgres, Redis, etc.) — with `autopoc=1` and `autopoc.vuln=<identifier>` (exact value from `vuln.json`). Auto mode stops containers by this label; unlabeled DB containers will leak and exhaust the container quota.
- Prefer `docker compose` for multi-container labs; set the same labels on **all** services (compose `labels:`).
- **Compose restart (mandatory):** never set `restart: always` / `yes` / `true` / `unless-stopped` / `on-failure`. Omit `restart` or use `restart: "no"` only. Auto-restart survives `docker stop` across Docker daemon restarts and exhausts the container quota.
- Use host port bindings on 127.0.0.1 when possible.
- Do not attack anything outside this lab.
- Memory/CPU limits: follow `limits.json` if present.
- If Docker start fails, or the lab cannot reach the required `lab_state`, still write `env.json` with `"accepted": false` and error in `notes`.
- Keep working until `env.json` **and** a Dockerfile are written. If you later receive a **conclude-phase** instruction, it overrides this keep-working rule immediately — stop new pulls/builds and finalize from confirmed facts only.
- Print confirmation after writing `env.json` **and** the Dockerfile.
