//! Integration tests for durable execution ledger wiring.

use eggsec::audit::{audit_event_from_enforcement_outcome, emit_audit_event};
use eggsec::config::{
    EnforcementContext, EnforcementOutcome, ExecutionPolicy, ExecutionSurface, LoadedScope,
    OperationDescriptor, OperationMode, OperationRisk,
};
use eggsec::execution_ledger::{configure_global_ledger, MemoryLedgerSink};
use eggsec_report_model::execution_ledger::{ExecutionLedgerRecord, LedgerPhase};
use std::sync::Arc;

fn sample_descriptor() -> OperationDescriptor {
    OperationDescriptor::new(
        "matrix-op".to_string(),
        OperationMode::StandardAssessment,
        OperationRisk::SafeActive,
        vec![],
        Some("127.0.0.1".to_string()),
        vec![],
        vec![],
        false,
        false,
        vec![],
    )
}

#[test]
fn emit_audit_event_appends_decision_ledger_row() {
    let sink = Arc::new(MemoryLedgerSink::new());
    configure_global_ledger(Some(sink.clone()));

    let scope = LoadedScope::default_empty();
    let ctx = EnforcementContext::mcp_strict(ExecutionPolicy::default(), scope);
    let descriptor = sample_descriptor();
    let outcome = EnforcementOutcome::Deny(eggsec::config::PolicyDecision::denied(
        "matrix-op",
        OperationMode::StandardAssessment,
        OperationRisk::SafeActive,
        vec![],
        "out of scope",
    ));
    let event = audit_event_from_enforcement_outcome(
        ExecutionSurface::McpServer,
        &ctx,
        &descriptor,
        &outcome,
        false,
        false,
        None,
        &[],
        Some("corr-matrix"),
        None,
    );
    emit_audit_event(&event);

    let lines = sink.lines();
    assert_eq!(lines.len(), 1);
    let record: ExecutionLedgerRecord = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(record.phase, LedgerPhase::Decision);
    assert_eq!(record.policy_decision_id, Some(event.decision.decision_id));
    assert_eq!(record.correlation_id.as_deref(), Some("corr-matrix"));

    configure_global_ledger(None);
}
