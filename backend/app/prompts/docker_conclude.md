# Conclude phase — stop and finalize Docker env

This is the **conclude** phase. It **overrides** any earlier instruction that told you to keep working, continue exploring, wait for results, or perform more actions. **Stop immediately.**

## Task
1. Inspect the working directory (`env.json`, `./build/`, Docker state if already started).
2. Write or finalize `env.json` based **only on what already exists** (running container, built image, ports).
3. Do **not** pull new images, rebuild from scratch, or start open-ended troubleshooting.
4. You may run a single `docker ps` / inspect to fill accurate ids/ports if a container was already started earlier in this session.
5. If sidecars (DB etc.) are running for this vuln, ensure they also have labels `autopoc=1` and `autopoc.vuln=<identifier>` when you can apply labels without rebuilding; note unlabeled sidecars in `notes`.
6. If compose files still contain `restart: always` / `yes` / `unless-stopped` / `on-failure`, rewrite to `restart: "no"` (or omit) before finishing — do not leave auto-restart enabled.
7. **Always write `failure_reason.md`** in this working directory (facts only). Later resumes/reruns will read it by path. Cover: what blocked a healthy running lab, what was already tried, and concrete next steps for the next turn. Prefer Chinese for the body text.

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
  "notes": "facts only",
  "status": "running|exited|absent"
}
```

`container_name` should be the app container. Prefer `vuln.json` → `naming.app` when that container exists; otherwise record the actual running name.

If nothing usable was created, set `"accepted": false`, `"status": "absent"`, and put the error in `notes`.

## failure_reason.md (mandatory in conclude)
```markdown
# docker phase failure reason

## Summary
（一句话说明为何未得到可用 running 靶场）

## What was attempted
- …

## Blockers
- …

## Suggested next steps
- …
```

If the lab already looks healthy (`accepted` + running), still write a short `failure_reason.md` stating residual risks / unfinished items, or that only finalize was needed — the pipeline deletes this file when the vulnerability later reaches `completed`.

After writing `env.json` and `failure_reason.md`, print one short confirmation line and stop.
