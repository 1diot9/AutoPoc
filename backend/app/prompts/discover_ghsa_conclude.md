# Conclude phase — finalize GHSA supplement merge

This is the **conclude** phase for discover pass 2 (GHSA). It **overrides** any earlier instruction to keep researching. **Stop immediately.**

## Task
1. Inspect the working directory (`ls`, `input.json`, `vulnerabilities.json`, `ghsa_new.json` if present, `known_vulnerabilities.json`).
2. If `ghsa_new.json` exists with candidates you already verified (or can quickly accept as matching the user request), **append** those verified entries into `vulnerabilities.json` without removing prior entries.
3. If you did not run the crawler or cannot verify candidates, **keep** the existing `vulnerabilities.json` as-is (pass-1 result). Still ensure it is valid JSON with an `accepted` flag and a `vulnerabilities` array.
4. Do **not** start broad new research. Do **not** delete catalogued or pass-1 entries.
5. Do **not** invent CVEs that are not in session files / `ghsa_new.json`.

## vulnerabilities.json schema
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

## vuln_type (required)
Exactly one of:
`rce` | `ssti` | `deserialization` | `jndi_injection` | `jdbc_attack` | `file_read` | `file_upload` | `file_delete` | `auth_bypass` | `sqli` | `xxe` | `path_traversal` | `ssrf` | `privilege_escalation` | `dos` | `xss` | `info_disclosure` | `other`

Do **not** output `severity`.

After writing / confirming the file, print one short confirmation line and stop.
