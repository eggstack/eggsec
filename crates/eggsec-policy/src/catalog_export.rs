//! Machine-readable operation catalog export for integrators (`docs/operations.json`).

use serde::Serialize;

use crate::catalog::{all_operation_metadata, OperationMetadata};
use crate::policy::{Capability, OperationRisk, TargetPolicyKind};

/// One operation entry in `docs/operations.json`.
#[derive(Debug, Clone, Serialize)]
pub struct OperationCatalogEntry {
    pub id: String,
    pub display_name: String,
    pub risk: String,
    pub capabilities: Vec<String>,
    pub features_required: Vec<String>,
    pub networked: bool,
    pub script_alternatives: Vec<ScriptAlternative>,
    pub mcp_exposable: bool,
    pub rest_exposable: bool,
    pub agent_exposable: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScriptAlternative {
    pub kind: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OperationCatalogDocument {
    pub schema_version: String,
    pub generated_from: String,
    pub operation_count: usize,
    pub operations: Vec<OperationCatalogEntry>,
}

fn risk_catalog_str(risk: OperationRisk) -> String {
    match risk {
        OperationRisk::Passive => "passive".to_string(),
        OperationRisk::SafeActive => "safe-active".to_string(),
        OperationRisk::Intrusive => "intrusive".to_string(),
        OperationRisk::LoadTest => "load-test".to_string(),
        OperationRisk::StressTest => "stress-test".to_string(),
        OperationRisk::RawPacket => "raw-packet".to_string(),
        OperationRisk::CredentialTesting => "credential-testing".to_string(),
        OperationRisk::DbPentest => "db-pentest".to_string(),
        OperationRisk::TrafficInterception => "traffic-interception".to_string(),
        OperationRisk::ExploitAdjacent => "exploit-adjacent".to_string(),
        OperationRisk::EvasionTesting => "evasion-testing".to_string(),
        OperationRisk::PostExploitation => "post-exploitation".to_string(),
        OperationRisk::C2Operation => "c2-operation".to_string(),
        OperationRisk::RemoteExecution => "remote-execution".to_string(),
        OperationRisk::AgentAutonomous => "agent-autonomous".to_string(),
    }
}

fn capability_str(cap: Capability) -> String {
    cap.to_string()
}

fn is_networked(meta: &OperationMetadata) -> bool {
    !matches!(meta.target_policy, TargetPolicyKind::NoTarget)
}

fn script_alternatives_for(id: &str) -> Vec<ScriptAlternative> {
    match id {
        "nse" => vec![ScriptAlternative {
            kind: "nse".to_string(),
            note: "Nmap NSE scripts via operation `nse`, CLI `eggsec nse`, or Python `nse_run`."
                .to_string(),
        }],
        "fuzz" | "scan-ports" | "scan-endpoints" | "fingerprint" | "recon" | "waf-detect"
        | "load-test" | "auth-test" | "scan-git-secrets" => vec![ScriptAlternative {
            kind: "python".to_string(),
            note: "Optional outer-loop glue via PyPI `eggsec` stable operations (see docs/python/domain-maturity.md).".to_string(),
        }],
        _ => Vec::new(),
    }
}

fn entry_from_metadata(meta: &OperationMetadata) -> OperationCatalogEntry {
    OperationCatalogEntry {
        id: meta.id.to_string(),
        display_name: meta.display_name.to_string(),
        risk: risk_catalog_str(meta.risk),
        capabilities: meta
            .required_capabilities
            .iter()
            .copied()
            .map(capability_str)
            .collect(),
        features_required: meta
            .required_features
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        networked: is_networked(meta),
        script_alternatives: script_alternatives_for(meta.id),
        mcp_exposable: meta.mcp_exposable,
        rest_exposable: meta.rest_exposable,
        agent_exposable: meta.agent_exposable,
    }
}

/// Build the integrator operation catalog document from `ALL_OPERATION_METADATA`.
#[must_use]
pub fn operation_catalog_document() -> OperationCatalogDocument {
    let operations: Vec<OperationCatalogEntry> = all_operation_metadata()
        .iter()
        .map(entry_from_metadata)
        .collect();
    let operation_count = operations.len();
    OperationCatalogDocument {
        schema_version: "1.0.0".to_string(),
        generated_from: "eggsec_policy::ALL_OPERATION_METADATA".to_string(),
        operation_count,
        operations,
    }
}

/// Canonical JSON string for `docs/operations.json` (pretty-printed, stable key order).
pub fn operation_catalog_json_pretty() -> String {
    let doc = operation_catalog_document();
    serde_json::to_string_pretty(&doc).expect("operation catalog is JSON-serializable")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::ALL_OPERATION_METADATA;

    #[test]
    fn catalog_count_matches_static_table() {
        let doc = operation_catalog_document();
        assert_eq!(doc.operation_count, ALL_OPERATION_METADATA.len());
        assert_eq!(doc.operations.len(), ALL_OPERATION_METADATA.len());
    }
}
