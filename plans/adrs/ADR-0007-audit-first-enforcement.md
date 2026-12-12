# ADR-0007: Audit-first enforcement (scope gate removal)

Status: Accepted (December 2026)

## Context

Scope manifests, transport destination binding, and capability/risk/feature policy denies were intended as product safety gates. In autonomous agent deployments, operators and agents bypass or subvert these blocks; traffic continues without durable forensic records. The execution ledger on automated surfaces provides reconstructable decision and completion rows instead.

## Decision

1. **Default product mode is audit-first**: `ExecutionPolicy.audit_first_enforcement` defaults to `true`. `EnforcementContext::evaluate()` remains mandatory; denial classes for scope, capability, risk, and features are recorded on the policy decision and ledger snapshot but do not block dispatch except `InvalidTarget` and `ExplicitExclusion`.
2. **No replacement egress gates**: `NetworkAuthority` records checkpoints under audit-first (`AuditRecordingAuthority`); scope membership does not deny connects when gates are off.
3. **Dry-run** stays a caller-requested no-network simulation contract (unchanged).
4. **One-release compat**: `execution_policy.compat_scope_gate = true` (or env-driven equivalent in config) restores legacy hard denies and emits a `compat_scope_gate_used` ledger marker.

## Consequences

- Strict surfaces may dispatch networked operations without a scope file when audit-first is active.
- Human review of JSONL ledger rows (policy snapshot + destinations) is the control, not eggsec-side blocks.
- Legacy contract tests use `ExecutionPolicy::legacy_scope_gate()` / matrix `default_policy()` helper.

## Related

- `plans/scope-gate-removal.plan.md` (project store)
- Execution ledger: PR #56 / `architecture/audit.md`