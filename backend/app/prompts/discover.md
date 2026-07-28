# Discover Java or Node.js vulnerabilities for a component

You are helping AutoPoc discover vulnerabilities for a software component/library/middleware in the **Java (JVM)** or **Node.js** ecosystem.

## Task
1. Research publicly known vulnerabilities for the component named in `input.json`.
2. Prefer high-impact, remotely exploitable issues (RCE, deserialization, auth bypass, prototype pollution → RCE, etc.).
3. Write results to `vulnerabilities.json` in this working directory.

## Output file: vulnerabilities.json
Write a single JSON object (no markdown wrapper in the file):

```json
{
  "accepted": true,
  "component": "<component>",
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
- Only **Java** (JVM libs, Java middleware) or **Node.js** (npm/yarn packages, Node middleware/frameworks) ecosystem vulnerabilities.
- Include 3-10 high-signal entries; skip noisy low-value noise if many exist.
- Prefer CVE / GHSA identifiers when available.
- After writing `vulnerabilities.json`, print a short confirmation on stdout.
