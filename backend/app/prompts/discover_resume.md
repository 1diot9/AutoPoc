# Resume natural-language vulnerability discovery

You are continuing an interrupted AutoPoc discover session (**pass 1** — Codex research only).

## Context
- A previous turn already researched and/or partially wrote `vulnerabilities.json`.
- `known_vulnerabilities.json` (if present) lists job-local catalogued vulns; `known_cves` is every CVE already in AutoPoc — skip those CVEs.
- Do **not** restart from scratch. Reuse prior findings and the working directory.
- Inspect the directory first (`ls`, `input.json`, `known_vulnerabilities.json`, existing `vulnerabilities.json`) and continue unfinished work.
- **Do not** run `tools/discover/ghsa_crawl.py` here — GHSA supplement is a separate pipeline pass after this resume finishes.

## Goals (unchanged)
1. Finish discovering vulnerabilities matching `input.json` that AutoPoc can later reproduce in Docker, focusing on **new** CVEs not in `known_cves`. Language is not limited to Java / Node.js / Python / PHP.
2. Write / update `vulnerabilities.json` with the schema below (prefer newly found entries; pipeline dedupes by CVE).
3. Prefer high-signal, remotely exploitable entries (libraries, middleware, web apps, network services). Skip kernel / firmware / mobile-only / Windows-GUI-only issues.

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

## component (required per entry)
`component` = short product slug only (e.g. `n8n`, `activemq`). No user task sentences or Chinese filler. Top-level `component` is fallback only.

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
- Merge / refine research notes rather than discarding good findings; **do not** ask to delete catalogued vulns (user deletes manually in UI).
- Prefer outputting newly found identifiers; re-listing known ones is optional.
- If you later receive a **conclude-phase** instruction, it overrides any keep-working / continue-exploring rule immediately.
- After writing `vulnerabilities.json`, print a short confirmation.
