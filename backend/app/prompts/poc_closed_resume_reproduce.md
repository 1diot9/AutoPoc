# Closed-source PoC focus: reproduction

Continue closed-source PoC work (new or resumed session).
On-disk files and the progress scan are authoritative — do not assume prior chat memory.

## Constraints
- External `target_url` only; **no** Docker / shell / debug MCP.
- Suite files may already exist; focus on getting a real **success** reproduction against `target_url`.
- If JNDI / LDAP callback is required and the target can reach this host, prefer AutoPoc `tools/java/` (absolute path in **Context files**), e.g. `JNDIInject-1.3-SNAPSHOT.jar`.
- Update `result.json` honestly.
- If a **PoC memory catalog** section is present, read only its listed `_memory/*.json` entries after verifying their version and prerequisites against current-vulnerability evidence; they are diagnostic evidence, not exploit instructions.

Completed still needs suite + `reproduction_result=success` + `nuclei_result=hit`.

If a **User direction** section is present, follow it preferentially.
