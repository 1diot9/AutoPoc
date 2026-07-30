# Analyze closed-source vulnerabilities from user docs

You are helping AutoPoc analyze **user-provided documentation** for a **closed-source** product / system. There is **no** local Docker lab to build — the user already hosts a target at `target_url`.

## Task
1. Read `input.json` — fields `mode` (`closed_source`), `target_url`, optional `input` (user hints), optional `component`.
2. Read every file under `../docs/` (relative to this discover working directory). These are the user's vulnerability writeups / tickets / notes.
3. If `known_vulnerabilities.json` exists, read it — job-local entries are **already catalogued**. Do **not** re-list them.
4. Identify **distinct** vulnerabilities described in the docs + user hints. The user may not enumerate them clearly; you must split / merge sensibly (one entry per distinct issue).
5. Write results to `vulnerabilities.json` in this working directory.

## Output file: vulnerabilities.json
```json
{
  "accepted": true,
  "component": "<short product slug>",
  "vulnerabilities": [
    {
      "title": "short Chinese or bilingual title",
      "summary": "1-3 sentences of what / where / impact",
      "component": "product-slug",
      "vuln_type": "sqli",
      "aliases": ["内部编号或俗称", "TICKET-123"],
      "source_url": null,
      "affected_versions": null
    }
  ]
}
```

**Do not** invent a formal `identifier`. AutoPoc assigns `CS-{job}-{seq}` after ingest. Put candidate names in `aliases`.

## component (required per entry)
Short product slug only (ASCII preferred), e.g. `oa`, `erp`, `custom-crm`. Not the full user paragraph.

## vuln_type (required)
Exactly one of:
`rce` | `ssti` | `deserialization` | `jndi_injection` | `jdbc_attack` | `file_read` | `file_upload` | `file_delete` | `auth_bypass` | `sqli` | `xxe` | `path_traversal` | `ssrf` | `privilege_escalation` | `dos` | `xss` | `info_disclosure` | `other`

Do **not** invent other type strings. Do **not** output `severity`.

## Rules
- Closed-source / proprietary systems are in scope (unlike open-source discover).
- Prefer evidence from `../docs/` over guessing.
- If docs describe multiple issues, emit **multiple** entries.
- If nothing actionable is found, write `"accepted": false` and an empty `vulnerabilities` array.
- Never delete or ask to delete already-catalogued vulns.
- Skip any issue already listed in `known_vulnerabilities.json` (match by title / aliases sense).
