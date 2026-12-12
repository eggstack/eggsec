# Codebase ↔ runtime validation workflow

**Audience:** Developers securing code they own; CI authors chaining Semgrep or CodeQL with eggsec dynamic checks.

Eggsec does **not** run Semgrep, CodeQL, or other SAST engines. Static tools stay in CI; this workflow documents how to turn their SARIF into **authorized dynamic validation** on operator-owned staging, with evidence in the execution ledger and SARIF.

Strategic fit: framework direction §3 (“closing the loop” repo finding → live check). Supply-chain native ops (`scan_git_secrets`, `generate_sbom`) are documented in [`architecture/supply_chain.md`](../architecture/supply_chain.md). WAF staging regression is an optional chapter in [`verticals/waf-regression.md`](../verticals/waf-regression.md).

## Roles

| Role | Responsibility |
|------|----------------|
| **CI / harness** | Run SAST, filter rules, map findings to validation strategies, supply staging URLs |
| **Eggsec executor** | Record policy snapshots on the ledger, dispatch ops, emit findings/SARIF |
| **Human reviewer** | Correlate ledger rows, merged SARIF, and harness logs via `correlation_id` |

Under **audit-first** defaults, eggsec **records** scope, capability, risk, feature, and destination facts on the ledger; it does **not** use them as dispatch-time denies (except legacy `compat_scope_gate` when explicitly enabled). Declared staging URLs and optional `--scope` values are **audit annotations** for review—not egress gates.

## Architecture

```mermaid
sequenceDiagram
    participant SAST as Semgrep/CodeQL (external)
    participant Harness as Harness orchestrator
    participant Eggsec as Eggsec (MCP/Python)
    participant Ledger as ledger.jsonl
    participant Review as Human review

    SAST->>Harness: SARIF 2.1.0
    Harness->>Harness: Map rule → validation op
    Harness->>Eggsec: scan_git_secrets / generate_sbom (repo)
    Harness->>Review: Ask for staging URL (never auto-prod)
    Harness->>Eggsec: fuzz_http / detect_waf / inspect_tls (staging)
    Eggsec->>Ledger: decision + completion rows
    Eggsec->>Harness: findings / SARIF
    Harness->>Review: merged SARIF + manifest.json
```

```text
┌─────────────────┐     SARIF/JSON      ┌──────────────────────┐
│ Semgrep/CodeQL  │ ──────────────────► │ Harness orchestrator │
│ (external)      │                     │ Python or CI job     │
└─────────────────┘                     └──────────┬───────────┘
                                                   │ correlation_id
                     ┌─────────────────────────────▼──────────────────────────┐
                     │ eggsec (mcp-serve / codegg-mcp / PyPI Engine)          │
                     │  • scan_git_secrets / generate_sbom (repo)             │
                     │  • fuzz_http / detect_waf / inspect_tls / … (staging)  │
                     └─────────────────────────────┬──────────────────────────┘
                                                   │ evidence bundle
                     ┌─────────────────────────────▼──────────────────────────┐
                     │ Merged SARIF + ledger.jsonl for human review           │
                     └────────────────────────────────────────────────────────┘
```

## Step-by-step

1. **Run external SAST** in CI with operator-owned rulesets (languages/paths you control).
2. **Filter** results to in-scope files; drop findings with no safe dynamic validation path.
3. **Map** each remaining finding to a validation strategy ([category table](#static-signal-to-eggsec-operation-map))—skip when no strategy exists.
4. **Declare staging** URLs/ports in the harness manifest and pass them into eggsec runs as explicit targets plus optional `Scope` / harness extensions (`harness.run_id`, `harness.repo_root`, `harness.commit`) for the ledger—never infer production URLs from source paths alone.
5. **Invoke eggsec** with a stable `correlation_id` per batch (Python `Engine`, or MCP JSON-RPC string `id`).
6. **Merge evidence**: static SARIF + eggsec dynamic SARIF + `manifest.json`; label each static finding `validated`, `not_validated`, or `inconclusive` in harness metadata.

### Dry-run and loopback fixtures

- **Dry-run:** Plan-only manifest (no network)—see `codebase_validation_orchestrator.py --dry-run`.
- **Loopback:** Set `EGGSEC_ALLOW_LOOPBACK_FIXTURE=1` and use `127.0.0.1` staging for CI fixtures, same as other Python examples.

## Static signal → eggsec operation map

Harness-owned table (not engine policy). Adjust rule-id patterns in [`scripts/codebase-bridge/sarif_findings.py`](../../scripts/codebase-bridge/sarif_findings.py).

| Static signal (example class) | Dynamic op | Target surface | Notes |
|------------------------------|------------|----------------|-------|
| Hardcoded secret / credential rule | `scan_git_secrets` | Repository root | Stable; `git-secrets` feature |
| Dependency / CVE / supply-chain rule | `generate_sbom` | Repository root | Stable; feed SBOM to external Grype—no exploit steps in eggsec |
| SQLi candidate in route | `fuzz_http` | Operator staging | Safe probes only; risk recorded on ledger |
| XSS / DOM reflection | `browser` (DOM XSS) | Operator staging | **Provisional** — `browser` feature, not in 22-op stable core |
| TLS misconfiguration | `inspect_tls` | Staging host | Hostname from declared URL |
| Exposed path / admin surface | `scan_endpoints` + `detect_waf` | Staging URL | Confirm exposure and filter presence |
| Service-specific check | `nse_run` | Scoped staging | Engine-mediated; strict automation needs approved execution bundles |

Skip mapping when validation would require exploit/bypass instructions or production targeting.

## Supply-chain front-end (repo)

| Operation | When |
|-----------|------|
| `scan_git_secrets` | Secret-pattern SAST hits; verify history and working tree |
| `generate_sbom` | Dependency/CVE classes; export CycloneDX/SPDX then scan with external SCA |

Both are stable Python/MCP ops—see [`docs/python/domain-maturity.md`](../python/domain-maturity.md).

## MCP surfaces

| Profile | Entry | Use in this workflow |
|---------|-------|----------------------|
| `ops-agent` | `eggsec mcp-serve` | Full toolkit: `fuzz`, git-secrets/SBOM tools when enabled, `waf-detect`, `inspect` family |
| `coding-agent` | `eggsec codegg-mcp` | Bounded repo/staging validation: `scan`, `endpoints`, `waf-detect`, `search` |

**codegg-mcp tool sequence (coding agents):**

1. Read `eggsec://coding-agent/workflow` (baseline header/cookie/endpoint checks).
2. `scan_git_secrets` / `generate_sbom` — use **`mcp-serve` (ops-agent)** or **Python** from the workspace root; coding-agent profile does not expose every supply-chain tool.
3. **Stop** and request a **human-supplied staging URL** for dynamic tranche; log it in `manifest.json` / ledger harness fields.
4. On staging: `waf-detect`, `endpoints`, then (ops-agent or Python) `fuzz` / `validate_waf` with explicit target parameters—never derived only from grep of production hostnames in source.

Clarifications:

- `mcp-serve` has **no** `--scope-file`; global `--scope` and targets in tool args are **audit metadata** under audit-first—not blocking gates.
- `codegg-mcp` is a distinct subcommand (alias `mcp-codegg`), not an alias of `mcp-serve`.

Deeper MCP narrative: [`INTEGRATOR_GUIDE.md`](../INTEGRATOR_GUIDE.md#codebase--runtime-bridge-codegg-mcp--python).

## SARIF merge semantics

- **Static** runs keep `tool.driver.name` (`Semgrep OSS`, `CodeQL`, …).
- **Dynamic** eggsec runs use `tool.driver.name` `eggsec` (or exporter default) and should set result properties:
  - `validation.run_id`
  - `validation.parent_finding_id` (matches harness `finding_id` / SARIF `partialFingerprints` policy)
  - `validation.correlation_id`
- **Post-processor:** [`scripts/codebase-bridge/merge_validation_sarif.py`](../../scripts/codebase-bridge/merge_validation_sarif.py) concatenates runs and tags provenance.
- **Future:** `eggsec report merge` subcommand if demand warrants; today harness scripts own merge.

## Evidence layout

Same bundle as [`INTEGRATOR_GUIDE.md`](../INTEGRATOR_GUIDE.md#evidence-bundle-agent--ci-handoff):

```text
manifest.json          # correlation_id, static findings, executions planned/run
ledger.jsonl           # eggsec execution ledger export
findings.json          # canonical findings
report.sarif           # merged static + dynamic SARIF
```

## Reference implementation

| Artifact | Path |
|----------|------|
| Workflow (this doc) | `docs/workflows/codebase-to-runtime-validation.md` |
| SARIF adapters | `scripts/codebase-bridge/` |
| Python orchestrator | `crates/eggsec-python/examples/codebase_validation_orchestrator.py` |
| Fixture SARIF | `crates/eggsec-python/fixtures/sarif/` |

```bash
# Plan only (no eggsec import required for mapping)
python3 crates/eggsec-python/examples/codebase_validation_orchestrator.py \
  --sarif crates/eggsec-python/fixtures/sarif/semgrep-minimal.sarif.json --dry-run

# Loopback dynamic tranche (after maturin develop)
EGGSEC_ALLOW_LOOPBACK_FIXTURE=1 EGGSEC_STAGING_URL=http://127.0.0.1/ \
  python3 crates/eggsec-python/examples/codebase_validation_orchestrator.py \
  --sarif crates/eggsec-python/fixtures/sarif/semgrep-minimal.sarif.json
```

## Optional DOM XSS path (`browser` feature)

For reflected XSS candidates, enable the engine `browser` feature and use DOM XSS checks on staging. API is provisional—not part of the 22-op Python stable core. Prefer recording `validation_outcome: inconclusive` when the feature is unavailable rather than ad-hoc curl from agents outside the ledger.

## Safety rails (integrators)

- Dynamic validation **only** on **authorized staging** you operate; the ledger is the control plane for agent-driven chains.
- If policy snapshots show a denial class, **do not** retry the same check with off-tool HTTP clients without logging—agents otherwise leave the audited path.
- Do **not** auto-target production URLs from static locations; paths and string literals are not consent to scan.
- Agent-driven workflows should always set `ledger_path` / export `ledger.jsonl` for review.

## Non-goals

- Embedding Semgrep/CodeQL or rule marketplaces inside eggsec.
- Autonomous planners or IDE plugins (harness vendors own UI).
- In-engine SAST productization.