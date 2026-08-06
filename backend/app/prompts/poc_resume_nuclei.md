# PoC focus: nuclei hit

Continue AutoPoc PoC work for the vulnerability in `vuln.json` / `env.json`
(new or resumed Codex session). On-disk files and the progress scan are authoritative —
do not assume prior chat memory.

## Focus (this turn)
Pipeline scanned disk: **artifacts are on disk** and `reproduction_result` is already **`success`**, but
`nuclei_result` is **not** `hit` (see **Pipeline progress scan** below).
**Priority this turn: make Nuclei detect the issue (`nuclei_result=hit`)**, then refresh `result.json`.
Do **not** restart PoC research or rewrite report from scratch unless templates clearly cannot work.

If `failure_reason.md` exists, **read it** and prioritize fixing those blockers (unless User direction overrides).
If a **PoC memory catalog** section is present, read only its listed `_memory/*.json` entries after verifying their version and prerequisites against current-vulnerability evidence; they are diagnostic evidence, not exploit instructions.

## Goals (nuclei first)
1. **Prefer public templates before rewriting from scratch:**
   - Search [projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) (and local `nuclei-templates` / `nuclei -tl` if available) by CVE / component / known template id.
   - If a public template fits: copy/adapt into `../nuclei/` with AutoPoc naming; keep references; tweak only what this lab needs.
   - If existing on-disk templates already came from a public source, fix/adapt those rather than inventing a parallel rule.
2. If no usable public template exists (or public ones miss after honest self-test), author/fix from the **confirmed** PoC request/response (paths, methods, payloads, status/body signals).
3. Self-test with `nuclei` CLI against the lab (`target_url` / host ports in `env.json`) when available.
4. Iterate until you get a real **hit**; record a short excerpt in `nuclei_output`.
5. Update `result.json`: keep `reproduction_result=success` only if still true; set `nuclei_result=hit` only with evidence from this turn.
6. Touch PoC / report only if needed for matcher fidelity or Chinese/path consistency — keep changes minimal.
7. Naming: `{组件名}-{cve-id}.yaml`（全小写连字符）；无 CVE 用 `{组件名}-{描述}.yaml`.

## Language (mandatory)
- Do not convert report/PoC to English. Nuclei `info` fields may stay English.

## result.json schema
```json
{
  "accepted": true,
  "reproduction_result": "success|fail|unknown",
  "nuclei_result": "hit|miss|skipped|unknown",
  "nuclei_output": "short excerpt or empty",
  "report_path": "../report.md",
  "poc_path": ".",
  "nuclei_path": "../nuclei",
  "exp_path": "../exp",
  "notes": "key observations — include nuclei self-test outcome"
}
```

## Rules
- Prefer **public template → adapt → self-test**; invent a new YAML only after search fails or public rules cannot hit this lab.
- Prefer fixing matchers / payloads over inventing a new exploit path.
- If a **User direction** section is present below, follow it preferentially while still completing Goals.
- If the lab is down, bring it back only as needed for nuclei self-test.
- **Never invent `nuclei_result=hit`** without a real template match against the lab (or documented equivalent evidence).
- Pipeline **completed** requires core suite (report / PoC / nuclei) + `reproduction_result=success` + `nuclei_result=hit`.
- If you later receive a **conclude-phase** instruction, it overrides keep-working rules immediately.
- Print confirmation after updating `result.json` (call out final `reproduction_result` and `nuclei_result`).
