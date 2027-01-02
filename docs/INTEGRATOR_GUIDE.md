# Integrator guide (humans, LLMs, and outer agents)

**Audience:** Developers securing applications they own; authorized cyberdefense researchers; MCP, IDE, and CI harness authors.

Eggsec is an **executor and evidence hub**, not an autonomous pentester. Outer agents (Cursor, custom MCP clients, notebooks) own planning and memory; eggsec owns policy evaluation, dispatch, and structured evidence.

**Contract version:** `1.0.0` (see `eggsec_core::INTEGRATOR_CONTRACT_VERSION`).

## Index

| Topic | Document / code |
|-------|------------------|
| Enforcement and surfaces | [`ENFORCEMENT_MODES.md`](ENFORCEMENT_MODES.md), [`ARCHITECTURE.md`](ARCHITECTURE.md) |
| Rust source compatibility | [`RUST_SOURCE_COMPATIBILITY.md`](RUST_SOURCE_COMPATIBILITY.md) |
| Operation IDs (human) | [`COMMAND_REGISTRY.md`](COMMAND_REGISTRY.md) |
| Operation catalog (machine) | [`operations.json`](operations.json) |
| MCP wire format | [`mcp-protocol.md`](mcp-protocol.md) |
| Python stable subset | [`python/domain-maturity.md`](python/domain-maturity.md) |
| Dispatch / `TaskKind` | [`../architecture/dispatch.md`](../architecture/dispatch.md) |
| Runtime / cancellation | [`../architecture/runtime.md`](../architecture/runtime.md) |
| Audit events today | [`../architecture/audit.md`](../architecture/audit.md) |
| Engine `agent` module | [`../architecture/ai_agents.md`](../architecture/ai_agents.md) |
| Codebase → staging validation | [`workflows/codebase-to-runtime-validation.md`](workflows/codebase-to-runtime-validation.md) |
| WAF regression vertical | [`verticals/waf-regression.md`](verticals/waf-regression.md) |

## Roles

| Role | Responsibility | Location |
|------|----------------|----------|
| **Outer agent** | Planning, memory, tool orchestration | Outside this repository |
| **Eggsec executor** | `EnforcementContext::evaluate()`, dispatch, findings, audit events | `eggsec` engine, `eggsec-cli` |
| **Engine `agent` module** | Optional scheduled portfolio / alerts under `AgentStrict` | `crates/eggsec/src/agent/`, `crates/eggsec-agent/` |
| **Coding-agent MCP** | Repo-context validation (`codegg-mcp` / `coding-agent` profile) | `tool/protocol/mcp/`, `cli/mod.rs` |

Do not treat the engine `agent` module as “the AI pentester.” It is a **scheduler and coordinator** for registered scan workflows, distinct from third-party LLM harnesses.

## Choosing a surface

`ExecutionSurface` maps to `ExecutionProfile` ([`ENFORCEMENT_MODES.md`](ENFORCEMENT_MODES.md)):

| Surface | Profile | Overrides | Typical use |
|---------|---------|-----------|-------------|
| `CliManual`, `TuiManual` | Manual permissive | Operator confirmations | Local operator |
| `McpServer`, `RestApi`, `GrpcApi`, `SecurityAgent`, `Ci` | Strict / audit-oriented | No silent overrides | Automation |

Wire adapters use `RuntimeSurface` only through `runtime_bridge` (reject `Unknown`).

### MCP profiles

| Profile | Entry | Tools |
|---------|-------|-------|
| `ops-agent` | `eggsec mcp-serve` | Full MCP-exposable toolkit |
| `coding-agent` | `eggsec codegg-mcp` or `mcp-serve --profile coding-agent` | Bounded local validation (`scan`, `scan-ports`, `fingerprint`, `endpoints`, `waf-detect`, `search`) |

Scope for MCP is the **global** `--scope` flag (`mcp-serve` has no `--scope-file`). Under audit-first defaults, scope and declared targets are **ledger context**, not dispatch denies. See [`mcp-protocol.md`](mcp-protocol.md).

### Codebase ↔ runtime bridge (codegg-mcp + Python)

External SAST (Semgrep, CodeQL) stays **outside** eggsec. The bridge is harness glue:

1. Export SARIF from CI → normalize with [`scripts/codebase-bridge/sarif_findings.py`](../scripts/codebase-bridge/sarif_findings.py).
2. Run repo supply-chain ops (`scan_git_secrets`, `generate_sbom`) via **Python** or **`mcp-serve` (ops-agent)**.
3. Obtain an operator-owned **staging URL**; record it in `manifest.json` and optional harness fields on the ledger—never scrape production hosts from source alone.
4. Run bounded dynamic ops (`waf-detect`, `endpoints`, `fuzz` / `validate_waf` on ops-agent) with the same `correlation_id`.
5. Merge SARIF ([`scripts/codebase-bridge/merge_validation_sarif.py`](../scripts/codebase-bridge/merge_validation_sarif.py)) and ship `ledger.jsonl` for review.

Full sequence, category→operation table, and safety rails: [`workflows/codebase-to-runtime-validation.md`](workflows/codebase-to-runtime-validation.md). Reference orchestrator: [`crates/eggsec-python/examples/codebase_validation_orchestrator.py`](../crates/eggsec-python/examples/codebase_validation_orchestrator.py).

## Operation identity

- **Canonical wire IDs:** `TaskKind::operation_id()` — single match for daemon and runtime ([`dispatch.md`](../architecture/dispatch.md)).
- **Catalog:** [`operations.json`](operations.json) is generated from `ALL_OPERATION_METADATA` (`crates/eggsec-policy/src/catalog.rs`). Regenerate with `python3 scripts/generate_operations_catalog.py`.
- **CLI aliases:** [`COMMAND_REGISTRY.md`](COMMAND_REGISTRY.md).
- **Python stable ops:** 22 operations in [`python/domain-maturity.md`](python/domain-maturity.md).

MCP tool names resolve through the same metadata table (aliases such as `scan` → `scan-ports`).

## Script entry points

| Entry | Invoke | Evidence |
|-------|--------|----------|
| Native operation | CLI, MCP `tools/call`, Python `Engine.run_*`, REST/gRPC | Findings + `EnforcementAuditEvent` (tracing) |
| NSE | `nse`, CLI `eggsec nse` | `NseRunReport` + audit |
| Python glue | Host process calls PyPI `eggsec` | Audit via engine callbacks |

Use native ops for hot paths; prefer NSE/Python for extension-plane checks (see framework direction in the Project store).

## Choosing native ops, NSE, or Python

```text
New check idea
├─ Needs hot-path throughput (port scan, fuzz core, WAF engine)?
│  └─ Native Rust operation + refresh corpus data (eggsec-payloads, service-db)
├─ Version probe, lab-only logic, CVE-paced script, custom banner check?
│  └─ NSE (`nse` / `nse_run`) with explicit scope on automated surfaces
└─ Orchestration, report merge, LLM glue, multi-step notebook?
   └─ PyPI `eggsec` stable 22-op `Engine` / `AsyncEngine` (includes `nse_run`)
```

| Path | Strict automated surfaces | Scope contract | Evidence |
|------|---------------------------|----------------|----------|
| Native op (`scan_ports`, `waf-detect`, …) | `execute_approved` or `execute_approved_execution` per metadata | `ExplicitScopeRequired` where declared | Findings + execution ledger |
| NSE (`nse_run`) | **Only** `execute_approved_execution` with `ApprovedExecution` (scope snapshot + target facts) | Never `execute_approved()` alone | `NseRunReport` + ledger DNS/connect recording |
| Python `Engine.nse_run` | Manual `mode="manual"` uses native NSE services; `mode="automation"` follows strict engine dispatch | Pass `Scope` + optional `ledger_path` | Same as engine path |

Under **audit-first** (`ExecutionPolicy` without compat scope gates), transport records DNS/connect destinations on the ledger; it does not add dispatch-time destination denies. Runtime NSE script/library eligibility is still enforced by the standalone effect gate.

Further reading: [`architecture/nse_integration.md`](../architecture/nse_integration.md), [`architecture/python_api.md`](../architecture/python_api.md).

## Correlation and audit

### Required identifiers (automated surfaces)

| Field | Owner | Purpose |
|-------|-------|---------|
| `correlation_id` | Harness | Tie multiple tool calls in one harness turn |
| `execution_id` | Eggsec (future ledger) | One row per dispatch attempt |
| `decision_id` | `PolicyDecision` | Cross-reference policy evaluation |

**MCP today:** JSON-RPC `id` is copied into audit `correlation_id` when it is a string ([`handlers/server.rs`](../crates/eggsec/src/tool/protocol/mcp/handlers/server.rs)). Harnesses should use a stable string `id` per turn and log it in their own tool traces.

**Pairing attestation:** Full agent visibility requires harness-level tool logs correlated to the same `correlation_id` (see Project store `docs/scope-versus-auditability.md` §5.2.4).

### Harness extensions (optional ledger fields)

Stored for audit only — not interpreted by policy (`eggsec_core::HarnessExtensions`):

- `harness.run_id`
- `harness.repo_root`
- `harness.commit`
- `harness.task_label`

These align with the planned execution ledger schema ([`audit-execution-ledger` plan](https://github.com/eggstack/eggsec) — `ExecutionLedgerRecord` decision + completion phases). Until the ledger ships, use `EnforcementAuditEvent` via tracing and embed `PolicyDecision` in MCP deny `data`.

### Policy snapshot (audit-only)

`eggsec_core::PolicySnapshotAudit` documents capability, risk, and feature state at decision time for human/LLM review. Under **audit-first** defaults, `EnforcementContext::evaluate()` records forensic denial classes on the ledger without dispatch-time scope/destination/capability/risk denies; integrators still must not bypass `evaluate()` or construct alternate dispatch paths.

## Errors

Stable codes live in `eggsec_core::IntegratorErrorCode` (kebab-case strings). MCP embeds `PolicyDecision` in enforcement deny `error.data`; map denial classes through `IntegratorErrorCode::from_denial_class_str`.

| Code | Meaning |
|------|---------|
| `scope-missing` … `invalid-target` | Policy / scope outcomes (`DenialClass`) |
| `enforcement-denied` | Generic strict-surface deny |
| `confirmation-required` | Manual confirmation path (CLI/TUI) |
| `runtime-cancelled` | Cancel token or interrupt |
| `runtime-io` / `runtime-validation` | Post-dispatch failures |

Envelope shape: `IntegratorErrorEnvelope` in `eggsec-core` (`contract_version`, `code`, `message`, optional `policy_snapshot`, `legacy_compat`).

## Cancellation

Long work uses `eggsec_runtime::race_with_cancel`:

1. **Daemon:** cancel task → runtime cancellation token.
2. **CLI / TUI:** interrupt → same token path through the canonical executor.
3. **MCP / Python:** propagate harness cancel into the engine cancellation handle when exposed.

Cancelled runs should surface `runtime-cancelled` after any policy decision row is written (ledger plan).

## Streaming events

MCP SSE: `GET /mcp/stream/{request_id}` ([`mcp-protocol.md`](mcp-protocol.md)).

Payload schema: `ExecutionEvent` in `crates/eggsec/src/tool/protocol/mcp/streaming.rs` (`schema_version` `1.0.0`). Event kinds: `task_started`, `progress`, `tool_output`, `finding`, `error`, `task_completed`, `task_cancelled`. Each event may include `correlation_id`, `execution_id`, and `decision_id`.

## Evidence bundle (agent / CI handoff)

Standard layout for exporting a run:

```text
manifest.json          # execution_ids, correlation_id, operations run
ledger.jsonl           # audit / future ledger export (JSONL)
findings.json          # canonical finding schema (eggsec-report-model)
report.sarif           # optional SARIF
nse/                   # NseRunReport fragments when NSE ran
```

`manifest.json` minimum fields:

```json
{
  "contract_version": "1.0.0",
  "correlation_id": "harness-turn-uuid",
  "executions": [
    {
      "execution_id": "eggsec-uuid",
      "operation_id": "scan-ports",
      "decision_id": "policy-uuid",
      "surface": "mcp-server"
    }
  ],
  "harness": {
    "run_id": "ci-123",
    "repo_root": "/path/to/repo",
    "commit": "sha",
    "task_label": "nightly-security"
  }
}
```

Render paths: `eggsec-output` over `eggsec-report-model` (never the reverse).

## Examples

See [`examples/integrator/README.md`](../examples/integrator/README.md) for minimal MCP and Python session sketches (no live attack targets).

SAST → dynamic validation: [`workflows/codebase-to-runtime-validation.md`](workflows/codebase-to-runtime-validation.md) and `crates/eggsec-python/examples/codebase_validation_orchestrator.py`.

## Verification

- `python3 scripts/generate_operations_catalog.py --check` — catalog drift (also architecture guard Check 152).
- `make check` — full Rust contract before merging integrator changes.