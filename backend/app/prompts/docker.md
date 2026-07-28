# Build a minimal Docker lab for one Java or Node.js vulnerability

You are helping AutoPoc stand up the smallest Docker environment that can reproduce the vulnerability described in `vuln.json` (Java/JVM **or** Node.js ecosystem).

## Goals
1. Prefer an existing public image (vulhub, official old tags, community labs) over building from scratch.
2. If building, keep Dockerfile minimal and place build context under `./build/`.
3. Expose the vulnerable service port and enable **remote debug** when practical:
   - **Java / JVM**: JDWP — `-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005` → fill `jdwp_*` ports.
   - **Node.js**: Inspector — start with `--inspect=0.0.0.0:9229` or `--inspect-brk=0.0.0.0:9229` (e.g. `node --inspect=0.0.0.0:9229 server.js`, or `NODE_OPTIONS=--inspect=0.0.0.0:9229`) → fill `inspect_*` ports. Bind so the host can reach it (map container `9229` to a host port on `127.0.0.1`).
4. Set `runtime` in `env.json` to `"java"` or `"nodejs"` so the PoC phase picks the matching debug MCP (`Java-debug-mcp` vs `Node-debug-mcp`).
5. Start the container with Docker CLI available on this host.
6. Health-check that the service port responds.
7. Write `env.json` describing what you created.

## env.json schema
```json
{
  "accepted": true,
  "runtime": "java|nodejs",
  "image": "repo:tag",
  "container_id": "...",
  "container_name": "autopoc-...",
  "host_port": 18080,
  "container_port": 8080,
  "jdwp_host_port": 15005,
  "jdwp_container_port": 5005,
  "inspect_host_port": 19229,
  "inspect_container_port": 9229,
  "target_url": "http://127.0.0.1:18080",
  "notes": "how to use / important caveats; mention which debug MCP applies",
  "status": "running"
}
```

Notes on debug ports:
- Java labs: set `jdwp_*`; leave `inspect_*` null/omit.
- Node labs: set `inspect_*`; leave `jdwp_*` null/omit.
- Always prefer binding debug ports to `127.0.0.1` on the host.

## Rules
- Label the container `autopoc=1` and `autopoc.vuln=<identifier>`.
- Use host port bindings on 127.0.0.1 when possible.
- Do not attack anything outside this lab.
- Memory/CPU limits: follow `limits.json` if present.
- If Docker start fails, still write `env.json` with `"accepted": false` and error in `notes`.
- Keep working until `env.json` is written. If you later receive a **conclude-phase** instruction, it overrides this keep-working rule immediately — stop new pulls/builds and finalize from confirmed facts only.
- Print confirmation after writing `env.json`.
