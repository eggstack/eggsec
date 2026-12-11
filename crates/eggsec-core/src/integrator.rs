//! Integrator-facing contract types: stable error codes, correlation fields,
//! harness metadata extensions, and audit policy snapshots.
//!
//! These types are dependency-light DTOs for MCP, REST, Python, and outer-agent
//! harnesses. They do not perform enforcement; the engine records policy state
//! alongside dispatch outcomes.

use serde::{Deserialize, Serialize};

/// Version of the integrator contract document and wire DTOs (`docs/INTEGRATOR_GUIDE.md`).
pub const INTEGRATOR_CONTRACT_VERSION: &str = "1.0.0";

/// Stable machine-readable error codes for integrators (MCP JSON-RPC, REST, Python).
///
/// Policy denial codes mirror legacy [`DenialClass`] wire strings for compatibility.
/// Runtime failures are distinct so harnesses can separate pre-dispatch policy
/// outcomes from post-dispatch execution errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IntegratorErrorCode {
    ScopeMissing,
    TargetOutOfScope,
    ExplicitExclusion,
    FeatureMissing,
    RiskPolicyDenied,
    CapabilityDenied,
    InvalidTarget,
    PolicyUnknown,
    EnforcementDenied,
    ConfirmationRequired,
    SurfaceProfileMismatch,
    RuntimeCancelled,
    RuntimeIo,
    RuntimeValidation,
    RateLimited,
    Unauthorized,
    Internal,
}

impl IntegratorErrorCode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ScopeMissing => "scope-missing",
            Self::TargetOutOfScope => "target-out-of-scope",
            Self::ExplicitExclusion => "explicit-exclusion",
            Self::FeatureMissing => "feature-missing",
            Self::RiskPolicyDenied => "risk-policy-denied",
            Self::CapabilityDenied => "capability-denied",
            Self::InvalidTarget => "invalid-target",
            Self::PolicyUnknown => "policy-unknown",
            Self::EnforcementDenied => "enforcement-denied",
            Self::ConfirmationRequired => "confirmation-required",
            Self::SurfaceProfileMismatch => "surface-profile-mismatch",
            Self::RuntimeCancelled => "runtime-cancelled",
            Self::RuntimeIo => "runtime-io",
            Self::RuntimeValidation => "runtime-validation",
            Self::RateLimited => "rate-limited",
            Self::Unauthorized => "unauthorized",
            Self::Internal => "internal",
        }
    }

    /// Map a legacy denial-class wire string (`scope-missing`, …) to a stable code.
    #[must_use]
    pub fn from_denial_class_str(s: &str) -> Self {
        match s {
            "scope-missing" => Self::ScopeMissing,
            "target-out-of-scope" => Self::TargetOutOfScope,
            "explicit-exclusion" => Self::ExplicitExclusion,
            "feature-missing" => Self::FeatureMissing,
            "risk-policy-denied" => Self::RiskPolicyDenied,
            "capability-denied" => Self::CapabilityDenied,
            "invalid-target" => Self::InvalidTarget,
            _ => Self::PolicyUnknown,
        }
    }
}

impl std::fmt::Display for IntegratorErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Serialize an error envelope for MCP `error.data` or REST bodies.
pub fn integrator_error_to_json(
    envelope: &IntegratorErrorEnvelope,
) -> Result<serde_json::Value, serde_json::Error> {
    serde_json::to_value(envelope)
}

/// JSON error envelope returned on automated surfaces (embedded in MCP `error.data`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegratorErrorEnvelope {
    pub contract_version: String,
    pub code: IntegratorErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_snapshot: Option<PolicySnapshotAudit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub legacy_compat: Option<LegacyCompatDenyPayload>,
}

/// Audit-only policy snapshot: capability, risk, and feature state at decision time.
///
/// Integrators review these fields in audit trails; they do not replace
/// `EnforcementContext::evaluate()` on current strict surfaces.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicySnapshotAudit {
    pub operation_id: String,
    pub risk: String,
    pub capabilities_required: Vec<String>,
    pub features_required: Vec<String>,
    pub denial_classes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_summary: Option<String>,
}

/// Legacy deny payload when `compat_scope_gate` (or extended compat policy) is enabled.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacyCompatDenyPayload {
    pub denial_classes: Vec<String>,
    pub denied_reasons: Vec<String>,
}

/// Correlation tuple propagated across tool calls in one harness turn.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExecutionCorrelation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_id: Option<String>,
}

/// Optional harness extensions stored in audit/ledger rows (not interpreted by policy).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HarnessExtensions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo_root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_label: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denial_class_roundtrip_strings() {
        for (s, code) in [
            ("scope-missing", IntegratorErrorCode::ScopeMissing),
            ("capability-denied", IntegratorErrorCode::CapabilityDenied),
        ] {
            assert_eq!(IntegratorErrorCode::from_denial_class_str(s), code);
            assert_eq!(code.as_str(), s);
        }
    }

    #[test]
    fn error_envelope_serializes() {
        let envelope = IntegratorErrorEnvelope {
            contract_version: INTEGRATOR_CONTRACT_VERSION.to_string(),
            code: IntegratorErrorCode::CapabilityDenied,
            message: "capability denied".to_string(),
            decision_id: Some("dec-1".to_string()),
            correlation_id: Some("corr-1".to_string()),
            execution_id: None,
            policy_snapshot: Some(PolicySnapshotAudit {
                operation_id: "fuzz".to_string(),
                risk: "intrusive".to_string(),
                capabilities_required: vec!["intrusive-fuzz".to_string()],
                features_required: vec![],
                denial_classes: vec!["capability-denied".to_string()],
                scope_summary: None,
            }),
            legacy_compat: None,
        };
        let json = serde_json::to_value(&envelope).unwrap();
        assert_eq!(json["code"], "capability-denied");
        assert_eq!(json["policy_snapshot"]["operation_id"], "fuzz");
    }
}
