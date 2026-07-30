# Conclude phase — stop and finalize Docker env

This is the **conclude** phase. It **overrides** any earlier instruction that told you to keep working, continue exploring, wait for results, or perform more actions. **Stop immediately.**

## Task
1. Inspect the working directory (`env.json`, `./build/`, Docker state if already started).
2. Write or finalize `env.json` based **only on what already exists** (running container, built image, ports).
3. Do **not** pull new images, rebuild from scratch, or start open-ended troubleshooting.
4. You may run a single `docker ps` / inspect to fill accurate ids/ports if a container was already started earlier in this session.
5. If sidecars (DB etc.) are running for this vuln, ensure they also have labels `autopoc=1` and `autopoc.vuln=<identifier>` when you can apply labels without rebuilding; note unlabeled sidecars in `notes`.

## env.json schema
```json
{
  "accepted": true,
  "runtime": "java|nodejs",
  "image": "repo:tag",
  "container_id": "...",
  "container_name": "autopoc-cve-YYYY-NNNN",
  "host_port": 18080,
  "container_port": 8080,
  "jdwp_host_port": 15005,
  "jdwp_container_port": 5005,
  "inspect_host_port": 19229,
  "inspect_container_port": 9229,
  "target_url": "http://127.0.0.1:18080",
  "notes": "facts only",
  "status": "running|exited|absent"
}
```

`container_name` should be the app container. Prefer `vuln.json` → `naming.app` when that container exists; otherwise record the actual running name.

If nothing usable was created, set `"accepted": false`, `"status": "absent"`, and put the error in `notes`.

After writing `env.json`, print one short confirmation line and stop.
