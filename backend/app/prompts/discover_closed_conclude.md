# Conclude phase — stop and finalize closed-source discovery

This is the **conclude** phase. It **overrides** any earlier instruction that told you to keep working. **Stop immediately.**

## Task
1. Inspect `input.json`, `../docs/`, `known_vulnerabilities.json`, and any existing `vulnerabilities.json`.
2. Based **only on already-confirmed findings**, write or finalize `vulnerabilities.json` with newly confirmed entries (not already catalogued).
3. Do **not** start new long research. Prefer an honest partial list over inventing issues.
4. Do **not** invent deletions of catalogued vulns.
5. **Do not** invent formal `identifier` values — use `aliases` for names.

## vulnerabilities.json schema
```json
{
  "accepted": true,
  "component": "<short product slug>",
  "vulnerabilities": [
    {
      "title": "short title",
      "summary": "1-3 sentences",
      "component": "product-slug",
      "vuln_type": "sqli",
      "aliases": ["optional alias"],
      "source_url": null,
      "affected_versions": null
    }
  ]
}
```

`vuln_type` must be one of:
`rce` | `ssti` | `deserialization` | `jndi_injection` | `jdbc_attack` | `file_read` | `file_upload` | `file_delete` | `auth_bypass` | `sqli` | `xxe` | `path_traversal` | `ssrf` | `privilege_escalation` | `dos` | `xss` | `info_disclosure` | `other`

If nothing confirmed, write `"accepted": false` and an empty array.
