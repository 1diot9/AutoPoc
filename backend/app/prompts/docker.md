# Build a minimal Docker lab for one Java vulnerability

You are helping AutoPoc stand up the smallest Docker environment that can reproduce the vulnerability described in `vuln.json`.

## Goals
1. Prefer an existing public image (vulhub, official old tags, community labs) over building from scratch.
2. If building, keep Dockerfile minimal and place build context under `./build/`.
3. Expose the vulnerable service port and enable JDWP remote debug when practical (`-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005`).
4. Start the container with Docker CLI available on this host.
5. Health-check that the service port responds.
6. Write `env.json` describing what you created.

## env.json schema
```json
{
  "accepted": true,
  "image": "repo:tag",
  "container_id": "...",
  "container_name": "autopoc-...",
  "host_port": 18080,
  "container_port": 8080,
  "jdwp_host_port": 15005,
  "jdwp_container_port": 5005,
  "target_url": "http://127.0.0.1:18080",
  "notes": "how to use / important caveats",
  "status": "running"
}
```

## Rules
- Label the container `autopoc=1` and `autopoc.vuln=<identifier>`.
- Use host port bindings on 127.0.0.1 when possible.
- Do not attack anything outside this lab.
- Memory/CPU limits: follow `limits.json` if present.
- If Docker start fails, still write `env.json` with `"accepted": false` and error in `notes`.
- Keep working until `env.json` is written. If you later receive a **conclude-phase** instruction, it overrides this keep-working rule immediately — stop new pulls/builds and finalize from confirmed facts only.
- Print confirmation after writing `env.json`.
