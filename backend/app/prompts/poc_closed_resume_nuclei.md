# Closed-source PoC focus: nuclei

Continue closed-source PoC work (new or resumed session).
On-disk files and the progress scan are authoritative — do not assume prior chat memory.

## Constraints
- External `target_url` only; **no** Docker / shell / debug MCP.
- Reproduction may already be `success`; focus on Nuclei templates that **hit** the authorized target.
- Update `result.json` (`nuclei_result` / `nuclei_output`).
- If a **PoC memory catalog** section is present, read only its listed `_memory/*.json` entries after verifying their version and prerequisites against current-vulnerability evidence; they are diagnostic evidence, not exploit instructions.

## Nuclei priority
1. **Search public templates first** ([projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates), local `nuclei-templates` / `nuclei -tl`) by CVE / component.
2. If found: adapt into `../nuclei/` (AutoPoc naming); self-test on `target_url`.
3. **Only if** no usable public rule exists (or public ones miss): write/fix a new template from confirmed PoC signals.
4. Never invent `nuclei_result=hit` without a real match.

Completed still needs suite + `reproduction_result=success` + `nuclei_result=hit`.

If a **User direction** section is present, follow it preferentially.
