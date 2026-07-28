# Resume natural-language vulnerability discovery

You are continuing an interrupted AutoPoc discover session.

## Context
- A previous turn already researched and/or partially wrote `vulnerabilities.json`.
- Do **not** restart from scratch. Reuse prior findings and the working directory.
- Inspect the directory first (`ls`, `input.json`, existing `vulnerabilities.json`) and continue unfinished work.

## Goals (unchanged)
1. Finish discovering Java or Node.js vulnerabilities matching `input.json`.
2. Write / update `vulnerabilities.json` with the schema below.
3. Prefer high-signal entries; only Java (JVM) or Node.js (npm) ecosystem.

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

Notes:
- `rce` includes command/code injection; `ssti` includes expression/template injection; `file_upload` includes ZipSlip.
- Do **not** invent other type strings. Do **not** output `severity` — severity is derived from `vuln_type`.
- When updating an older list that used `severity` without `vuln_type`, add a valid `vuln_type` and remove `severity`.

## Rules
- Prefer continuing the prior approach unless it is clearly wrong.
- If a **User direction** section is present below, follow that direction preferentially while still completing the Goals.
- If no User direction is given, continue unfinished work as before.
- Merge / refine the existing list rather than discarding good entries.
- If you later receive a **conclude-phase** instruction, it overrides any keep-working / continue-exploring rule immediately.
- After writing `vulnerabilities.json`, print a short confirmation.
