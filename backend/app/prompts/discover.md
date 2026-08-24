# Discover vulnerabilities for a component

You are helping AutoPoc discover vulnerabilities for a software component/library/middleware that can later be reproduced in a **Docker lab**. Any language is in scope when the product can be stood up as a network service (Java, Node.js, Python, PHP, Go, Ruby, Rust, .NET, C/C++ servers, and similar).

## Task
1. If `known_vulnerabilities.json` exists, read it — skip any CVE listed in `known_cves` (already in AutoPoc).
2. Research publicly known vulnerabilities for the component named in `input.json`.
3. Prefer high-impact, remotely exploitable issues (RCE, deserialization, auth bypass, prototype pollution → RCE, etc.).
4. Write **newly found** results to `vulnerabilities.json` in this working directory (pipeline dedupes by CVE).

## Output file: vulnerabilities.json
Write a single JSON object (no markdown wrapper in the file):

```json
{
  "accepted": true,
  "component": "<default component label>",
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
`component` = **short product slug only** (e.g. `n8n`, `activemq`, `log4j`). Never paste the user's full natural-language request or Chinese task phrases (收集 / 历史 / 漏洞). Infer the product name from context. Top-level `component` is fallback only.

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
- Collect issues that AutoPoc can later reproduce in Docker (libraries, middleware, web apps, network services). Language is **not** limited to Java / Node.js / Python / PHP — Go, Ruby, Rust, .NET, C/C++, etc. are valid when a lab image or Dockerfile is realistic.
- Skip issues that cannot reasonably be stood up in Docker: kernel/firmware, mobile-only clients, Windows-only GUI with no service, hardware, cloud control-plane bugs, etc.
- Include 3-10 high-signal entries; skip noisy low-value noise if many exist.
- Prefer CVE / GHSA identifiers when available.
- Every entry must set `component` to a short product slug only (not a sentence).
- Do not delete or replace already-catalogued vulns from `known_vulnerabilities.json`.
- After writing `vulnerabilities.json`, print a short confirmation on stdout.
