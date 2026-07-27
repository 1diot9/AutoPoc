# Discover Java vulnerabilities for a component

You are helping AutoPoc discover Java-related vulnerabilities for a software component/library/middleware.

## Task
1. Research publicly known vulnerabilities for the component named in `input.json`.
2. Prefer high-impact, remotely exploitable issues (RCE, deserialization, auth bypass).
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
| `rce` | RCE | includes command injection / code injection |
| `ssti` | SSTI | includes expression injection / template injection (SpEL/OGNL/EL) |
| `deserialization` | 反序列化 | |
| `jndi_injection` | JNDI注入 | |
| `jdbc_attack` | JDBC攻击 | |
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
| `other` | 其他 | only if none of the above fit |

Do **not** invent other type strings. Do **not** output `severity` — severity is derived from `vuln_type` by AutoPoc.

## Rules
- Only Java ecosystem vulnerabilities (JVM libs, Java middleware).
- Include 3-10 high-signal entries; skip noisy low-value noise if many exist.
- Prefer CVE / GHSA identifiers when available.
- After writing `vulnerabilities.json`, print a short confirmation on stdout.
