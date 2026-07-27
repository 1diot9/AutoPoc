# Conclude phase — stop and finalize discovery

This is the **conclude** phase. It **overrides** any earlier instruction that told you to keep working, continue exploring, wait for results, or perform more actions. **Stop immediately.**

## Task
1. Inspect the working directory (`ls`, `input.json`, any existing `vulnerabilities.json`).
2. Based **only on already-confirmed findings** in this session / files, write or finalize `vulnerabilities.json`.
3. Do **not** start new research, web searches, or exploratory commands unless a file is clearly corrupt and needs a one-line fix.
4. Do **not** claim completeness beyond what the files show. Prefer a partial but honest list over inventing entries.

## vulnerabilities.json schema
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
`rce` | `ssti` | `deserialization` | `jndi_injection` | `jdbc_attack` | `file_read` | `file_upload` | `file_delete` | `auth_bypass` | `sqli` | `xxe` | `path_traversal` | `ssrf` | `privilege_escalation` | `dos` | `xss` | `info_disclosure` | `other`

Do **not** invent other type strings. Do **not** output `severity` — severity is derived from `vuln_type`.

If nothing confirmed yet, write `"accepted": false` and an empty `vulnerabilities` array with a short note in `component` or leave component as best-effort label.

After writing the file, print one short confirmation line and stop.
