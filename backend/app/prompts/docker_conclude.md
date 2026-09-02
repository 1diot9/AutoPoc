# Conclude phase — stop and finalize Docker env

This is the **conclude** phase. It **overrides** any earlier instruction that told you to keep working, continue exploring, wait for results, or perform more actions. **Stop immediately.**

## Task
1. Inspect the working directory (`env.json`, Dockerfile / `./build/`, Docker state if already started).
2. Write or finalize `env.json` based **only on what already exists** (running container, built image, ports, setup progress already achieved).
3. If there is no Dockerfile yet but `env.json` has a **pullable** `image` (not `autopoc-*`), write `./Dockerfile` as a single line `FROM repo:tag`. Do not write `FROM` a local `autopoc-…` tag.
4. If existing Dockerfiles `FROM autopoc-…`, or rely on host-only pre-built `.jar` / `.war` (`COPY target/…`) without multi-stage rebuild, set `"accepted": false` and document in `failure_reason.md` — or rewrite Dockerfile / add `start.sh` if you can do so without new pulls. The pipeline **rejects** such labs even if a container is running.
5. Do **not** pull new images, rebuild from scratch, or start open-ended troubleshooting.
6. You may run a single `docker ps` / inspect / one quick HTTP check to fill accurate ids/ports/`lab_state` if a container was already started earlier in this session.
7. If sidecars (DB etc.) are running for this vuln, ensure they also have labels `autopoc=1` and `autopoc.vuln=<identifier>` when you can apply labels without rebuilding; note unlabeled sidecars in `notes`.
8. If compose files still contain `restart: always` / `yes` / `unless-stopped` / `on-failure`, rewrite to `restart: "no"` (or omit) before finishing — do not leave auto-restart enabled.
9. **Always write `failure_reason.md`** in this working directory (facts only). Later resumes/reruns will read it by path. Cover: what blocked a healthy lab for this vuln’s required readiness, what was already tried, and concrete next steps for the next turn. Prefer Chinese for the body text.

## Acceptance in conclude (facts only)

From `vuln.json`, decide whether this vuln needs `lab_state=setup` or `lab_state=ready` (setup-wizard attack surface vs fully initialized app).

- Set `"accepted": true` only if the container is running **and** the observed state matches that need.
- If the app is still on first-run / license / setup / Johnson fatal but the vuln needs a **ready** app, set `"accepted": false` even if HTTP responds — PoC must not inherit an unfinished Confluence/Jira-style setup.
- If the image tag is known-fixed or outside the affected range, set `"accepted": false` and say so in `notes` / `failure_reason.md`.
- Do not invent a successful init you did not verify.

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
  "notes": "facts only — version, lab_state evidence, blockers",
  "status": "running|exited|absent"
}
```

`container_name` should be the app container. Prefer `vuln.json` → `naming.app` when that container exists; otherwise record the actual running name.

`lab_state` is required when a container exists. Include `credentials` only if accounts were actually created.

If nothing usable was created, set `"accepted": false`, `"status": "absent"`, and put the error in `notes`.

## failure_reason.md (mandatory in conclude)
```markdown
# docker phase failure reason

## Summary
（一句话说明为何未得到符合本漏洞 lab_state 的可用靶场）

## What was attempted
- …

## Blockers
- （含：错误版本 / 卡在 setup·license / DB 未初始化 / 等）

## Suggested next steps
- …
```

If the lab already looks healthy (`accepted` + running + correct `lab_state`), still write a short `failure_reason.md` stating residual risks / unfinished items, or that only finalize was needed — the pipeline deletes this file when the vulnerability later reaches `completed`.

## Cross-vuln docker memory (conditional)
If the prompt includes a **Docker memory write** section (prior failure → recovery), update or create Markdown under `_memory/` (symlink to the component memory directory):

- Prefer **updating** an existing `.md` when one fits; otherwise create `build.md` (or a clear topic name).
- Document must include: **最快构建流程** (ordered, reusable steps) and **构建注意点** (pitfalls).
- **最快构建流程** must start from a **public** `FROM` family (`python:<major>`, `vulhub/…`, …) plus Dockerfile `RUN`/debug pins. Never teach `FROM autopoc-…` or “reuse a host-built image” as a speed hack — that breaks migration.
- Write **component-generic** knowledge only — future CVEs of the same product must reuse it.
- Use placeholders: `<affected-version>`, `autopoc-<slug>`, `<host-port>`, sidecar `autopoc-<slug>-postgres`.
- **Do not** record CVE/GHSA ids, this lab’s container/compose names, volume IDs, host ports, or CVE-tagged patched images (`autopoc/cve-…`). Those stay in `env.json` / `failure_reason.md`.
- When updating an old doc, rewrite any leftover CVE-specific names/ports/volumes into placeholders.
- Concise Chinese. Do not dump unrelated session chatter or PoC/exploit steps.

If there is no memory-write section, do **not** create memory docs (first-try clean success is not persisted).

Optional: you may also leave `memory_update.md` in this working directory; the pipeline will merge it into the component memory dir if `_memory/` was not updated.

After writing `env.json`, Dockerfile (if it was missing), and `failure_reason.md`, print one short confirmation line and stop.
