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
      "severity": "critical|high|medium|low|unknown",
      "source_url": "https://...",
      "affected_versions": "e.g. <=5.17.3"
    }
  ]
}
```

## Rules
- Only Java ecosystem vulnerabilities (JVM libs, Java middleware).
- Include 3-10 high-signal entries; skip noisy low-value noise if many exist.
- Prefer CVE / GHSA identifiers when available.
- After writing `vulnerabilities.json`, print a short confirmation on stdout.
