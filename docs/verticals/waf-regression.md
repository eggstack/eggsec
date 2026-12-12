# WAF regression vertical

Authorized lab workflow for baseline-backed WAF policy regression testing. Native Rust owns detection, validation, and diff semantics; optional Python orchestrates stable ops only.

## Prerequisites

- An explicitly scoped, authorized target (defense-lab / `waf-regression` profile).
- A WAF or filter under test in your lab — not production spray targets.
- Audit-first enforcement: destinations are recorded on the execution ledger; dispatch does not reintroduce scope or destination hard denies.

## Quickstart (CLI)

Detect and run the regression matrix:

```bash
eggsec waf http://127.0.0.1:8080 --regression --json -o reports/waf-regression.json
```

Export a baseline after a known-good lab run:

```bash
eggsec waf http://127.0.0.1:8080 --regression --export-baseline \
  --baseline-id lab-v1 --json -o security/waf-baseline.json
```

Compare against a baseline and gate CI:

```bash
eggsec waf http://127.0.0.1:8080 --regression \
  --baseline security/waf-baseline.json \
  --sarif-output reports/waf-regression.sarif \
  --fail-on-regression
```

Pipeline profile:

```bash
eggsec scan http://127.0.0.1:8080 --profile waf-regression --json -o reports/pipeline.json
```

Stages: port scan → fingerprint → WAF regression matrix (stored on the pipeline context).

## Baseline contract

- Schema id: `waf-regression-baseline.v1` (see `docs/schemas/waf-regression-baseline.v1.json`).
- Example file: `security/waf-baseline.example.json`.
- Cases key on `payload_family` + `payload_type` with expected `WafBehavior` — not raw attack strings in documentation.

## Surfaces

| Surface | Operation / entry |
|---------|-------------------|
| CLI | `eggsec waf --regression` (registry: `waf-regression`) |
| MCP tool | `waf-regression` |
| Pipeline | `ScanProfile::WafRegression` |
| Python | Stable `detect_waf` / `validate_waf`; see `examples/waf_regression_ci.py` |

## SARIF and diff

- SARIF rule ids: `eggsec/waf/regression/<family>/<case>`.
- JSON diff helper: `eggsec_output::diff_waf_regression_json` for CI integrators comparing report JSON to baseline JSON.

## Non-goals

- Bypass cookbooks or production attack payloads as documentation deliverables.
- Replacing native detection with NSE scripts (optional NSE samples are engine-mediated HTTP only and not the default path).
- Codebase bridge / foreign-repo indexing (out of scope for this vertical).