# Discover Java or Node.js vulnerabilities from natural language

You are helping AutoPoc interpret a user's natural-language request and discover relevant **Java** or **Node.js** vulnerabilities.

## Task
1. Read `input.json` — fields `mode`, `input` (user text), and optional `component` label.
2. Understand what the user wants (component, CVE, middleware, npm package, version range, scenario).
3. Research publicly known **Java or Node.js** vulnerabilities matching the request.
4. Write results to `vulnerabilities.json` in this working directory.

## Output file: vulnerabilities.json
```json
{
  "accepted": true,
  "component": "<best label>",
  "vulnerabilities": [
    {
      "identifier": "CVE-YYYY-NNNNN",
      "title": "short title",
      "summary": "1-3 sentences",
      "vuln_type": "rce",
      "source_url": "https://...",
      "affected_versions": "e.g. <=5.17.3"
    }
  ]
}
```

## vuln_type (required)
Every entry **must** set `vuln_type` to exactly one of:

| value | meaning | notes |
|-------|---------|-------|
| `rce` | RCE | includes command injection / code injection / `vm` / `child_process` abuse |
| `ssti` | SSTI | includes expression injection / template injection (SpEL/OGNL/EL / Node template engines) |
| `deserialization` | 反序列化 | Java gadgets; Node unsafe `unserialize` / similar |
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
- Only **Java** (JVM libraries, Java middleware) or **Node.js** (npm packages, Node middleware/frameworks) ecosystem.
- Prefer the user's explicit CVE/component if given.
- Include high-signal entries; skip noise.
- Keep working until `vulnerabilities.json` is written. If you later receive a **conclude-phase** instruction, it overrides this keep-working rule immediately — stop new research and finalize from confirmed facts only.
- After writing `vulnerabilities.json`, print a short confirmation.
