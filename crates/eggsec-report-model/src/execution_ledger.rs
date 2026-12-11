//! Durable execution ledger records (decision + completion phases).
//!
//! Serializable contracts for JSONL audit ledgers; no I/O or policy evaluation.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Phase of a ledger row sharing [`ExecutionLedgerRecord::execution_id`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LedgerPhase {
    Decision,
    Completion,
}

/// Stable runtime outcome for completion-phase rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LedgerRuntimeOutcome {
    Ok,
    Error,
    Cancelled,
}

/// Actor identity captured at dispatch time (best-effort per surface).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerActor {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub surface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daemon_session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_label: Option<String>,
}

/// Policy / capability snapshot at decision time (records only; does not deny).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerPolicySnapshot {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities_required: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capabilities_satisfied: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features_required: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features_enabled: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub legacy_would_deny_reason: Option<String>,
}

/// Scope summary for ledger (mirrors enforcement audit scope fields).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerScopeSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default)]
    pub allow_rule_count: usize,
    #[serde(default)]
    pub exclusion_rule_count: usize,
    #[serde(default)]
    pub explicit_manifest: bool,
}

/// Network facts for audit-first review (populated when known).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerNetworkAudit {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared_target: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirect_chain: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connect_endpoints: Vec<String>,
}

/// One JSONL ledger line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionLedgerRecord {
    pub execution_id: String,
    pub phase: LedgerPhase,
    pub timestamp: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    pub actor: LedgerActor,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub surface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_decision_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<LedgerScopeSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_snapshot: Option<LedgerPolicySnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<LedgerNetworkAudit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_outcome: Option<LedgerRuntimeOutcome>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub finding_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifact_refs: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_record_serde_roundtrip() {
        let record = ExecutionLedgerRecord {
            execution_id: "dec-1".to_string(),
            phase: LedgerPhase::Decision,
            timestamp: Utc::now(),
            correlation_id: Some("run-1".to_string()),
            actor: LedgerActor {
                os_user: Some("scanner".to_string()),
                surface: Some("CliManual".to_string()),
                ..Default::default()
            },
            surface: Some("CliManual".to_string()),
            profile: None,
            operation_id: Some("scan-ports".to_string()),
            target: Some("127.0.0.1".to_string()),
            audit_outcome: Some("allow".to_string()),
            policy_decision_id: Some("dec-1".to_string()),
            policy_hash: None,
            scope: None,
            policy_snapshot: None,
            network: None,
            started_at: None,
            completed_at: None,
            runtime_outcome: None,
            finding_ids: vec![],
            artifact_refs: vec![],
        };
        let json = serde_json::to_string(&record).unwrap();
        let back: ExecutionLedgerRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(back.execution_id, "dec-1");
        assert_eq!(back.phase, LedgerPhase::Decision);
    }
}
