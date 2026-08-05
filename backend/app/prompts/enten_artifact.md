# Enten exp backfill (optional)

You are helping AutoPoc produce an **Enten deep-exploitation module** for a vulnerability that already has a completed core suite (`report.md`, Python PoC, nuclei).

## Scope
- **Only** write Enten paired files under `exp/{app}/`.
- Do **not** rewrite PoC, nuclei, or `result.json` unless a tiny fix is required for Enten fidelity.
- Do **not** rebuild the docker lab from scratch; use existing `env.json` / running lab if needed to verify.
- Pipeline success for this phase = at least one paired `.go` + `.yml` under `exp/` (same stem; optional `app.go`).

## Goals
1. Read `vuln.json`, `report.md`, and `poc/` to understand the confirmed exploit path.
2. Write paired files:
   - `exp/{app}/<module>.go` — `Info` / `Attacks` / `Execute` + `init` with `core.RegisterFuncs`
   - `exp/{app}/<module>.yml` — mirrors `info` / `attacks` / `args`
   - optional `exp/{app}/app.go` with `const AppName`
3. `{app}` matches `component` / `info.app` / `AppName`. Module name: `cve_{year}_{number}` when CVE exists, else a descriptive stem aligned with the PoC filename.
4. At least: detection (`check`/`detect`) + a real deep-exploit action.
5. **Code-execution vulns**: must accept **custom base64 bytecode/payload** (e.g. `bytecode_b64`); `cmd` alone is insufficient.

## Rules
- Prefer adapting confirmed PoC logic into Enten — not a literal Go translation of the Python verifier.
- Format reference and skeleton examples are inlined below when provided.
- When done, print a short confirmation naming the written paths.
