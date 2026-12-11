//! Durable JSONL execution ledger (decision + completion phases).
//!
//! Complements [`crate::audit::EnforcementAuditEvent`] tracing with append-only
//! records suitable for session reconstruction and compliance export.

mod sink;

pub use sink::{
    configure_global_ledger, configure_ledger_from_config, global_ledger_sink,
    AppendFileLedgerSink, LedgerSink, MemoryLedgerSink, NoopLedgerSink, TracingBridgeLedgerSink,
};

use crate::audit::{AuditOutcome, EnforcementAuditEvent, ScopeAudit};
use crate::config::{ApprovedOperation, ExecutionSurface, OperationDescriptor, OperationRisk};
use crate::policy_bridge::features::current_enabled_features;
use chrono::Utc;
pub use eggsec_report_model::execution_ledger::LedgerRuntimeOutcome;
use eggsec_report_model::execution_ledger::{
    ExecutionLedgerRecord, LedgerActor, LedgerPhase, LedgerPolicySnapshot, LedgerScopeSummary,
};

/// Append one ledger row through the configured global sink.
pub fn append_record(record: ExecutionLedgerRecord) {
    if let Some(sink) = global_ledger_sink() {
        if let Err(e) = sink.append(&record) {
            tracing::warn!(error = %e, phase = ?record.phase, "execution ledger append failed");
        }
    }
}

/// Decision-phase row from a normalized enforcement audit event.
pub fn decision_record_from_audit(
    event: &EnforcementAuditEvent,
    actor: LedgerActor,
    descriptor: Option<&OperationDescriptor>,
) -> ExecutionLedgerRecord {
    let execution_id = event.decision.decision_id.clone();
    let policy_snapshot = descriptor.map(policy_snapshot_from_descriptor);
    ExecutionLedgerRecord {
        execution_id,
        phase: LedgerPhase::Decision,
        timestamp: event.timestamp,
        correlation_id: event.correlation_id.clone(),
        actor,
        surface: Some(format!("{}", event.surface)),
        profile: Some(format!("{:?}", event.profile)),
        operation_id: Some(event.operation_id.clone()),
        target: event.target.clone(),
        audit_outcome: Some(audit_outcome_str(event.outcome).to_string()),
        policy_decision_id: Some(event.decision.decision_id.clone()),
        policy_hash: event.policy_hash.clone(),
        scope: Some(scope_summary_from_audit(&event.scope)),
        policy_snapshot,
        network: None,
        started_at: None,
        completed_at: None,
        runtime_outcome: None,
        finding_ids: Vec::new(),
        artifact_refs: Vec::new(),
    }
}

/// Completion-phase row after canonical dispatch finishes.
pub fn completion_record(
    approved: &ApprovedOperation,
    started_at: chrono::DateTime<Utc>,
    runtime_outcome: LedgerRuntimeOutcome,
    message: Option<String>,
    artifact_refs: Vec<String>,
) -> ExecutionLedgerRecord {
    let descriptor = approved.descriptor();
    let execution_id = approved
        .audit_event_id()
        .map(str::to_string)
        .unwrap_or_else(|| approved.decision().decision_id.clone());
    ExecutionLedgerRecord {
        execution_id,
        phase: LedgerPhase::Completion,
        timestamp: Utc::now(),
        correlation_id: None,
        actor: default_actor_for_surface(approved.surface()),
        surface: Some(format!("{}", approved.surface())),
        profile: Some(format!("{:?}", approved.profile())),
        operation_id: Some(descriptor.operation.clone()),
        target: descriptor.target.clone(),
        audit_outcome: None,
        policy_decision_id: Some(approved.decision().decision_id.clone()),
        policy_hash: None,
        scope: None,
        policy_snapshot: Some(policy_snapshot_from_descriptor(descriptor)),
        network: None,
        started_at: Some(started_at),
        completed_at: Some(Utc::now()),
        runtime_outcome: Some(runtime_outcome),
        finding_ids: Vec::new(),
        artifact_refs: if message.is_some() {
            let mut refs = artifact_refs;
            if let Some(m) = message {
                refs.push(format!("error:{m}"));
            }
            refs
        } else {
            artifact_refs
        },
    }
}

pub fn record_completion_for_approved(
    approved: &ApprovedOperation,
    started_at: chrono::DateTime<Utc>,
    runtime_outcome: LedgerRuntimeOutcome,
    error_message: Option<&str>,
) {
    let record = completion_record(
        approved,
        started_at,
        runtime_outcome,
        error_message.map(str::to_string),
        Vec::new(),
    );
    append_record(record);
}

pub fn default_actor_for_surface(surface: ExecutionSurface) -> LedgerActor {
    LedgerActor {
        os_user: std::env::var("USER")
            .ok()
            .or_else(|| std::env::var("USERNAME").ok()),
        surface: Some(format!("{surface}")),
        ..Default::default()
    }
}

fn audit_outcome_str(outcome: AuditOutcome) -> &'static str {
    match outcome {
        AuditOutcome::Allow => "allow",
        AuditOutcome::Warn => "warn",
        AuditOutcome::Confirmed => "confirmed",
        AuditOutcome::Deny => "deny",
        AuditOutcome::ConfirmationRequired => "confirmation-required",
    }
}

fn scope_summary_from_audit(scope: &ScopeAudit) -> LedgerScopeSummary {
    LedgerScopeSummary {
        source: Some(format!("{:?}", scope.source)),
        path: scope.path.clone(),
        allow_rule_count: scope.allow_rule_count,
        exclusion_rule_count: scope.exclusion_rule_count,
        explicit_manifest: scope.explicit_manifest,
    }
}

fn policy_snapshot_from_descriptor(descriptor: &OperationDescriptor) -> LedgerPolicySnapshot {
    let enabled = current_enabled_features();
    let features_required: Vec<String> = descriptor.required_features.clone();
    let features_enabled: Vec<String> = features_required
        .iter()
        .filter(|f| enabled.contains(f))
        .cloned()
        .collect();
    let capabilities_required: Vec<String> = descriptor
        .required_capabilities
        .iter()
        .map(|c| format!("{c:?}"))
        .collect();
    LedgerPolicySnapshot {
        risk: Some(risk_label(descriptor.risk)),
        capabilities_required,
        capabilities_satisfied: None,
        features_required,
        features_enabled,
        legacy_would_deny_reason: None,
    }
}

fn risk_label(risk: OperationRisk) -> String {
    format!("{risk:?}")
}

/// Export JSONL lines matching optional `correlation_id` filter (`None` = all).
pub fn export_jsonl(sink: &MemoryLedgerSink, correlation_id: Option<&str>) -> Vec<String> {
    sink.lines_matching(correlation_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::audit_event_from_enforcement_outcome;
    use crate::config::{
        EnforcementContext, EnforcementOutcome, ExecutionPolicy, LoadedScope, OperationDescriptor,
        OperationMode, OperationRisk,
    };
    fn sample_descriptor() -> OperationDescriptor {
        OperationDescriptor::new(
            "scan-ports".to_string(),
            OperationMode::StandardAssessment,
            OperationRisk::SafeActive,
            vec![],
            Some("127.0.0.1".to_string()),
            vec!["udp-scan".to_string()],
            vec![],
            false,
            false,
            vec![],
        )
    }

    #[test]
    fn decision_record_round_trips_json() {
        let scope = LoadedScope::default_empty();
        let ctx = EnforcementContext::manual_permissive(ExecutionPolicy::default(), scope.clone());
        let descriptor = sample_descriptor();
        let outcome = EnforcementOutcome::Allow(crate::config::PolicyDecision::allowed(
            "test",
            OperationMode::StandardAssessment,
            OperationRisk::SafeActive,
            vec![],
        ));
        let event = audit_event_from_enforcement_outcome(
            ExecutionSurface::CliManual,
            &ctx,
            &descriptor,
            &outcome,
            false,
            false,
            None,
            &[],
            Some("corr-1"),
            None,
        );
        let record = decision_record_from_audit(
            &event,
            default_actor_for_surface(event.surface),
            Some(&descriptor),
        );
        let json = serde_json::to_string(&record).unwrap();
        let back: ExecutionLedgerRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(back.phase, LedgerPhase::Decision);
        assert_eq!(back.correlation_id.as_deref(), Some("corr-1"));
        assert_eq!(back.policy_decision_id, Some(event.decision.decision_id));
    }

    #[test]
    fn memory_sink_filters_by_correlation() {
        use std::sync::Arc;
        let sink = Arc::new(MemoryLedgerSink::new());
        configure_global_ledger(Some(sink.clone()));
        let scope = LoadedScope::default_empty();
        let ctx = EnforcementContext::manual_permissive(ExecutionPolicy::default(), scope);
        let descriptor = sample_descriptor();
        let outcome = EnforcementOutcome::Deny(crate::config::PolicyDecision::denied(
            "test",
            OperationMode::StandardAssessment,
            OperationRisk::SafeActive,
            vec![],
            "deny test",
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
            Some("run-a"),
            None,
        );
        append_record(decision_record_from_audit(
            &event,
            default_actor_for_surface(event.surface),
            Some(&descriptor),
        ));
        let lines = export_jsonl(&sink, Some("run-a"));
        assert_eq!(lines.len(), 1);
        configure_global_ledger(None);
    }
}
