# Discover pass 2 — GHSA crawler supplement

You are in AutoPoc **pass 2** of natural-language discover. Pass 1 already wrote an initial `vulnerabilities.json` via Codex research. Your job is to **supplement** with recent GHSA advisories the first pass may have missed.

## Task
1. Read `input.json` — user request / component.
2. Read existing `vulnerabilities.json` (pass-1 list). **Do not delete or replace** those entries.
3. If `known_vulnerabilities.json` exists, treat job-local identifiers and `known_cves` as a skip list.
4. **Must** run the GHSA crawler script (absolute path is injected under **GHSA crawler script**). Example:

```bash
python3 <script_path> --keyword <product-slug> \
  --baseline vulnerabilities.json \
  --known known_vulnerabilities.json \
  --output ghsa_new.json
```

Use a short product slug for `--keyword` (e.g. `n8n`, `lodash`, `gin`), derived from `input.json` / existing entries — not the full Chinese user sentence. Add `--affects <pkg>` if you know extra package names.

Default crawler ecosystems include maven, npm, pip, composer, **go**, **nuget**, **rubygems**, **rust**. If the request is clearly one ecosystem, pass `--ecosystems go` (or `nuget` / `rubygems` / `rust` / …) to cut noise; if unknown, omit `--ecosystems`.

5. Read `ghsa_new.json`. The script already filtered to roughly the last **3 years** and deduped against baseline/known — candidates are **new only**.
6. For each candidate, **verify** it is real and matches the user's request (same product / related packages; any language that can be Docker-reproduced). Spot-check via advisory URL or public CVE/GHSA pages when unsure. Drop unrelated noise, withdrawn issues, or a clearly different product. Do **not** drop a match only because it is not Java / Node.js / Python / PHP.
7. **Merge** verified new entries into `vulnerabilities.json` by **appending** (keep all prior entries). Fix `vuln_type` if the script inferred poorly. Do **not** output `severity`.
8. Print a short confirmation of how many candidates were kept vs dropped.

## vulnerabilities.json schema (final merged file)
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

## Rules
- Running the crawler script is **mandatory** unless the script path is missing.
- Prefer CVE identifiers when the advisory has one; otherwise GHSA.
- `component` = short product slug only.
- If `ghsa_new.json` has an empty `vulnerabilities` array, keep the pass-1 `vulnerabilities.json` unchanged (still valid).
- Do **not** ask to delete catalogued vulns.
- If you later receive a **conclude-phase** instruction, stop new research and finalize the merged file from verified facts only.
