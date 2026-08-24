# Discover vulnerabilities from natural language

You are helping AutoPoc interpret a user's natural-language request and discover relevant vulnerabilities that can later be reproduced in a **Docker lab**. Any language is in scope when the product can be stood up as a network service (Java, Node.js, Python, PHP, Go, Ruby, Rust, .NET, C/C++ servers, and similar).

This is **pass 1** (Codex research only). A later pipeline pass will run a GHSA crawler — **do not** call any GHSA crawl script in this pass.

## Task
1. Read `input.json` — fields `mode`, `input` (user text), and optional `component` label.
2. If `known_vulnerabilities.json` exists, read it first — job-local entries are **already catalogued**; `known_cves` lists every CVE already in AutoPoc (any job). Treat those CVEs as a skip list.
3. Understand what the user wants (component, CVE, middleware, package ecosystem, version range, scenario).
4. Research publicly known vulnerabilities matching the request (any language that can be Docker-reproduced), focusing on **new** CVEs not in `known_cves`.
5. Write results to `vulnerabilities.json` in this working directory.

## Output file: vulnerabilities.json
```json
{
  "accepted": true,
  "component": "<default / best-effort label>",
  "vulnerabilities": [
    {
      "identifier": "CVE-YYYY-NNNNN",
      "title": "short title",
      "summary": "1-3 sentences",
      "component": "activemq",
      "vuln_type": "rce",
      "source_url": "https://...",
      "affected_versions": "e.g. <=5.17.3"
    }
  ]
}
```

## component (required per entry)
`component` is **only** the affected software product name — a **short slug**, not the user's task sentence.

| User request (input) | Correct `component` | Wrong |
|----------------------|---------------------|-------|
| 收集 n8n 的历史漏洞 | `n8n` | `收集n8n的历史漏洞` |
| activemq RCE CVE | `activemq` | `activemq 历史漏洞` |
| lodash prototype pollution | `lodash` | `Node.js lodash vulnerabilities` |
| django SSTI / pickle RCE | `django` | `Python django 历史漏洞` |
| thinkphp RCE | `thinkphp` | `PHP thinkphp 历史漏洞` |
| gin path traversal | `gin` | `Go gin 历史漏洞` |
| rails RCE | `rails` | `Ruby on Rails 历史漏洞` |

Rules:
- One product name per entry (e.g. `n8n`, `activemq`, `log4j`, `express`, `django`). ASCII slug; no Chinese prose, no「收集/历史/漏洞」.
- `input.json` → `component` / `input` are the **user query** for research — **do not** copy them verbatim into vulnerability tags.
- Multi-product results: each entry gets **its own** short product slug. Top-level `component` in the JSON file is fallback only when an entry omits it.

## vuln_type (required)
Every entry **must** set `vuln_type` to exactly one of:

| value | meaning | notes |
|-------|---------|-------|
| `rce` | RCE | includes command injection / code injection / `vm` / `child_process` / `eval` / `os.system` abuse |
| `ssti` | SSTI | includes expression injection / template injection (SpEL/OGNL/EL / Jinja2 / Mako / Node template engines) |
| `deserialization` | 反序列化 | Java gadgets; Node unsafe `unserialize`; Python `pickle` / `yaml.load` / similar |
| `jndi_injection` | JNDI注入 | Java-oriented |
| `jdbc_attack` | JDBC攻击 | Java-oriented |
| `file_read` | 任意文件读取 | |
| `file_upload` | 任意文件上传 | includes ZipSlip |
| `file_delete` | 任意文件删除 | |
| `auth_bypass` | 认证绕过 | |
| `sqli` | SQL注入 | |
| `xxe` | XXE | |
| `path_traversal` | 路径穿越 | |
| `ssrf` | SSRF | |
| `privilege_escalation` | 越权 | IDOR / broken access control |
| `dos` | DoS | |
| `xss` | XSS | |
| `info_disclosure` | 信息泄露 | |
| `other` | 其他 | only if none of the above fit (e.g. prototype pollution without a clearer type — prefer `rce` when it yields code execution) |

Do **not** invent other type strings. Do **not** output `severity` — severity is derived from `vuln_type` by AutoPoc.

## Rules
- Collect issues AutoPoc can later reproduce in Docker (libraries, middleware, web apps, network services). Do **not** drop a match only because it is not Java / Node.js / Python / PHP.
- Skip issues that cannot reasonably be stood up in Docker: kernel/firmware, mobile-only clients, Windows-only GUI with no service, hardware, cloud control-plane bugs, etc.
- Prefer the user's explicit CVE/component if given.
- Include high-signal entries; skip noise.
- Every entry must include `component` as a **short product slug only** (e.g. `n8n`), never the full user task text.
- **Do not** remove, replace, or ask to delete already-catalogued vulns. Catalogued records are only removed by the user in the UI.
- Prefer writing **newly found** vulnerabilities in `vulnerabilities.json` (pipeline dedupes by CVE across all jobs). Re-listing known CVEs is harmless but not required.
- If everything matching the request is already in `known_cves` / job-local list, write `"accepted": true` with an empty `vulnerabilities` array (or only truly new entries).
- **Do not** run `tools/discover/ghsa_crawl.py` or any GHSA crawl helper in this pass — that is reserved for the next pipeline stage.
- Keep working until `vulnerabilities.json` is written. If you later receive a **conclude-phase** instruction, it overrides this keep-working rule immediately — stop new research and finalize from confirmed facts only.
- After writing `vulnerabilities.json`, print a short confirmation.
