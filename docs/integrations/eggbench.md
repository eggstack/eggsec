# eggbench integration

[eggbench](https://github.com/eggstack/eggbench) is the eggstack qualification harness for load, security, and SynVoid workspaces. Eggsec remains the **executor**; eggbench owns experiment plans, `.eggb` bundles, and cross-tool orchestration.

## Canonical drivers

| eggbench driver | Eggsec surface |
|-----------------|----------------|
| `eggsec-load` | `eggsec load` / load-test pipeline profiles |
| `eggsec-waf` | `eggsec waf` regression and detection vertical |

SynVoid qualification layouts live under eggbench `qualification/synvoid/v1|v2`; eggsec exposes `synvoid-local` and `synvoid-regression` scan profiles and `IntendedUse::SynvoidRegression` for authorized lab targets.

## CI pattern

1. Build or install `eggsec-cli` from a released or eggpack-qualified artifact.
2. Run eggbench `plan` / `qualify` with a workspace that invokes eggsec binaries (or MCP) against fixtures.
3. Do **not** link eggbench crates into the eggsec engine — invoke processes only.

See also eggbench `docs/synvoid-qualification.md` and `docs/VERIFICATION.md` for Rust gates eggpack should call (`make check`).