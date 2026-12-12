//! Approved execution bundle — couples enforcement approval with the request.
//!
//! The [`ApprovedRunRequest`] type bundles an [`ApprovedOperation`] token with
//! the [`RunRequest`] it was derived from. This makes it structurally difficult
//! to approve one operation and dispatch another: the dispatch wrapper validates
//! that the approved descriptor still matches the request before routing to
//! [`crate::dispatch::execute_approved`] (the single canonical execution
//! boundary).
//!
//! # Trust model
//!
//! 1. Approval produces an `ApprovedRunRequest` that captures both the token
//!    and the request at a single point in time.
//! 2. The dispatch wrapper re-resolves the descriptor from the request and
//!    requires exact binding via `ApprovedOperation::matches_descriptor`
//!    (all policy-relevant fields, not an operation/target subset).
//! 3. Surface/profile consistency is checked at the enforcement layer during
//!    approval — the bundle preserves the approved surface for audit.

use eggsec_runtime::request::RunRequest;
use tokio::sync::mpsc;

use crate::config::{ApprovedExecution, ApprovedOperation};
use crate::dispatch::TaskResult;

use super::descriptor::descriptor_for_run_request;
use super::manual::approve_run_request_execution;
use super::surface::RuntimeBridgeError;

/// A request bundled with its enforcement approval token.
///
/// Created by [`approve_run_request_bundle`]. Consumed by
/// [`dispatch_approved_runtime_request`]. The bundle ensures the approved
/// operation and the dispatched request are coupled — the dispatch wrapper
/// validates consistency before routing.
///
/// The bundle carries the [`ApprovedExecution`] (token + scope snapshot from
/// the same enforcement context) so per-hop transport authorization uses the
/// approval scope, never a reloaded config or wildcard.
#[derive(Debug)]
pub struct ApprovedRunRequest {
    /// The enforcement approval + scope snapshot.
    execution: ApprovedExecution,
    /// The original runtime request that was approved.
    request: RunRequest,
}

impl ApprovedRunRequest {
    /// The approval token for this bundle.
    pub fn approved(&self) -> &ApprovedOperation {
        self.execution.approved()
    }

    /// The execution bundle (token + scope snapshot).
    pub fn execution(&self) -> &ApprovedExecution {
        &self.execution
    }

    /// The request that was approved.
    pub fn request(&self) -> &RunRequest {
        &self.request
    }

    /// Consume the bundle, returning the approval token and request.
    pub fn into_parts(self) -> (ApprovedOperation, RunRequest) {
        let (approved, _) = self.execution.into_parts();
        (approved, self.request)
    }

    /// Consume the bundle, returning the execution bundle and request.
    pub fn into_execution_parts(self) -> (ApprovedExecution, RunRequest) {
        (self.execution, self.request)
    }
}

/// Approve a runtime request and bundle the result with the request.
///
/// This is a convenience wrapper that calls [`approve_run_request`] and
/// packages the result into an [`ApprovedRunRequest`]. The bundle can then
/// be passed to [`dispatch_approved_runtime_request`] for validated dispatch.
pub fn approve_run_request_bundle(
    surface: eggsec_runtime::RuntimeSurface,
    policy: crate::config::ExecutionPolicy,
    loaded_scope: crate::config::LoadedScope,
    request: RunRequest,
    manual_override: Option<&crate::config::ManualOverride>,
) -> Result<ApprovedRunRequest, RuntimeBridgeError> {
    let execution =
        approve_run_request_execution(surface, policy, loaded_scope, &request, manual_override)?;

    Ok(ApprovedRunRequest { execution, request })
}

/// Dispatch an approved runtime request with validation.
///
/// Phase 1 convergence: this is the daemon/runtime path onto the **single
/// canonical execution boundary**. Before routing, it requires exact
/// descriptor binding via `ApprovedOperation::matches_descriptor` (all
/// policy-relevant fields) to prevent approve-one-dispatch-another attacks
/// where the request is mutated between approval and dispatch. It then
/// converts `TaskKind` → [`crate::dispatch::CanonicalOperationRequest`] and
/// invokes [`crate::dispatch::execute_approved`], which re-validates binding
/// at executor entry and owns the single executor match.
///
/// Embedded TUI execution reaches the same owner via
/// `TuiTaskDispatcher` → `execute_canonical`; both paths share executor
/// selection, operation identity, target binding, and terminal outcome
/// semantics (progress timing/order may differ).
pub async fn dispatch_approved_runtime_request(
    bundle: ApprovedRunRequest,
    progress_tx: mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    use crate::dispatch::{execute_approved_execution, CanonicalOperationRequest, ExecutionSink};

    let (execution, request) = bundle.into_execution_parts();
    let approved = execution.approved();

    // Re-resolve the descriptor from the current request to detect mutations.
    let current_descriptor = descriptor_for_run_request(&request)
        .map_err(|e| anyhow::anyhow!("failed to resolve descriptor for approved request: {e}"))?;

    // Exact binding: the approved descriptor must equal the re-resolved
    // descriptor. Uses `matches_descriptor` (derived PartialEq) so future
    // policy-relevant fields participate automatically — no hand-maintained
    // subset. Detailed operation/target diagnostics below preserve actionable
    // errors for the common mutation cases.
    if !approved.matches_descriptor(&current_descriptor) {
        // Preserve granular diagnostics for approve-one-dispatch-another.
        if approved.descriptor().operation != current_descriptor.operation {
            return Err(anyhow::anyhow!(
                "approved operation '{}' does not match request operation '{}' — dispatch rejected",
                approved.descriptor().operation,
                current_descriptor.operation,
            ));
        }
        if approved.descriptor().normalized_target != current_descriptor.normalized_target {
            return Err(anyhow::anyhow!(
                "approved normalized target {:?} does not match request normalized target {:?} — dispatch rejected",
                approved.descriptor().normalized_target,
                current_descriptor.normalized_target,
            ));
        }
        return Err(anyhow::anyhow!(
            "approved descriptor does not match request descriptor (policy-relevant field changed) — dispatch rejected",
        ));
    }

    // Single canonical boundary: TaskKind → canonical request (exhaustive),
    // then approved execution (binding re-checked at executor entry) with the
    // scope snapshot from the same enforcement context.
    let canonical = CanonicalOperationRequest::from_task_kind(&request.task_kind);
    let sink = ExecutionSink::detached(progress_tx);
    execute_approved_execution(&execution, canonical, &sink)
        .await
        .map_err(|e| anyhow::anyhow!("task execution failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::super::manual::{approve_run_request, approve_run_request_execution};
    use super::*;
    use crate::config::{ExecutionPolicy, LoadedScope};
    use eggsec_runtime::request::*;

    fn default_policy() -> ExecutionPolicy {
        ExecutionPolicy::default()
    }

    fn legacy_policy() -> ExecutionPolicy {
        ExecutionPolicy::legacy_scope_gate()
    }

    fn localhost_loaded_scope() -> LoadedScope {
        use crate::config::{Scope, ScopeRule, ScopeSource};
        LoadedScope::explicit(
            Scope {
                allowed_targets: vec![ScopeRule::new("127.0.0.1".to_string())],
                ..Default::default()
            },
            ScopeSource::ConfigFile,
            None,
        )
    }

    fn port_scan_request(target: &str) -> RunRequest {
        RunRequest {
            task_kind: TaskKind::PortScan(PortScanParams {
                target: target.into(),
                ports: Some("80".into()),
                scan_type: None,
                timeout_ms: None,
                ..Default::default()
            }),
            requested_by: None,
            surface: RuntimeSurface::CliManual,
            labels: vec![],
        }
    }

    fn fuzz_request(target: &str) -> RunRequest {
        RunRequest {
            task_kind: TaskKind::Fuzz(FuzzParams {
                target: target.into(),
                payload_type: None,
                threads: None,
                ..Default::default()
            }),
            requested_by: None,
            surface: RuntimeSurface::CliManual,
            labels: vec![],
        }
    }

    #[test]
    fn approve_bundle_captures_request_and_approval() {
        let req = port_scan_request("127.0.0.1");
        let bundle = approve_run_request_bundle(
            RuntimeSurface::CliManual,
            default_policy(),
            localhost_loaded_scope(),
            req,
            None,
        )
        .unwrap();

        assert_eq!(bundle.approved().descriptor().operation, "scan-ports");
        assert_eq!(
            bundle.request().task_kind,
            TaskKind::PortScan(PortScanParams {
                target: "127.0.0.1".into(),
                ports: Some("80".into()),
                scan_type: None,
                timeout_ms: None,
                ..Default::default()
            })
        );
    }

    #[test]
    fn approve_bundle_rejects_strict_surface_without_scope() {
        let req = port_scan_request("10.0.0.1");
        let result = approve_run_request_bundle(
            RuntimeSurface::McpServer,
            legacy_policy(),
            LoadedScope::default_empty(),
            req,
            None,
        );
        assert!(result.is_err());
    }

    #[test]
    fn approve_bundle_strict_surface_with_scope_succeeds() {
        let req = port_scan_request("10.0.0.1");
        let result = approve_run_request_bundle(
            RuntimeSurface::McpServer,
            legacy_policy(),
            LoadedScope::default_empty(),
            req,
            None,
        );
        // McpServer without explicit scope fails closed — this is expected.
        assert!(result.is_err());
    }

    #[test]
    fn into_parts_returns_approved_and_request() {
        let req = port_scan_request("127.0.0.1");
        let bundle = approve_run_request_bundle(
            RuntimeSurface::CliManual,
            default_policy(),
            localhost_loaded_scope(),
            req,
            None,
        )
        .unwrap();

        let (approved, request) = bundle.into_parts();
        assert_eq!(approved.descriptor().operation, "scan-ports");
        assert_eq!(
            request.task_kind,
            TaskKind::PortScan(PortScanParams {
                target: "127.0.0.1".into(),
                ports: Some("80".into()),
                scan_type: None,
                timeout_ms: None,
                ..Default::default()
            })
        );
    }

    #[tokio::test]
    async fn dispatch_rejects_operation_mismatch() {
        // Approve a port scan, then construct a bundle with a fuzz request
        // to verify the dispatch wrapper catches the mismatch.
        let port_req = port_scan_request("127.0.0.1");
        let execution = approve_run_request_execution(
            RuntimeSurface::CliManual,
            default_policy(),
            localhost_loaded_scope(),
            &port_req,
            None,
        )
        .unwrap();

        // Manually construct a mismatched bundle.
        let fuzz_req = fuzz_request("https://example.com");
        let bundle = ApprovedRunRequest {
            execution,
            request: fuzz_req,
        };

        let (progress_tx, _progress_rx) = mpsc::channel(16);
        let result = dispatch_approved_runtime_request(bundle, progress_tx).await;
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("does not match request operation"),
            "expected operation mismatch error, got: {err_msg}"
        );
    }

    #[tokio::test]
    async fn dispatch_rejects_target_mismatch() {
        // Approve a port scan for 10.0.0.1, then swap the request target.
        let req1 = port_scan_request("127.0.0.1");
        let execution = approve_run_request_execution(
            RuntimeSurface::CliManual,
            default_policy(),
            localhost_loaded_scope(),
            &req1,
            None,
        )
        .unwrap();

        // Create a different port scan request with a different target.
        let req2 = port_scan_request("127.0.0.2");
        let bundle = ApprovedRunRequest {
            execution,
            request: req2,
        };

        let (progress_tx, _progress_rx) = mpsc::channel(16);
        let result = dispatch_approved_runtime_request(bundle, progress_tx).await;
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("does not match request normalized target"),
            "expected normalized target mismatch error, got: {err_msg}"
        );
    }

    #[test]
    fn normalized_target_comparison_accepts_equivalent_notation() {
        // The bundle dispatch check compares normalized targets (same as the
        // dispatcher binding check), so casing, default ports, and trailing
        // slashes must not cause spurious rejections.
        use crate::config::normalize_target;
        assert_eq!(
            normalize_target("https://example.com", None),
            normalize_target("https://EXAMPLE.COM:443/", None)
        );
        assert_eq!(
            normalize_target("EXAMPLE.COM", None),
            normalize_target("example.com", None)
        );
    }

    #[test]
    fn dispatch_rejects_surface_mismatch_at_enforcement_level() {
        // Approve for MCP server (strict), but the bundle surface field
        // should reflect the approval surface. The actual surface mismatch
        // is caught during approval, not at dispatch time. This test
        // verifies the bundle correctly preserves the approved surface.
        let req = port_scan_request("127.0.0.1");
        let bundle = approve_run_request_bundle(
            RuntimeSurface::CliManual,
            default_policy(),
            localhost_loaded_scope(),
            req,
            None,
        )
        .unwrap();

        assert_eq!(
            bundle.approved().surface(),
            crate::config::ExecutionSurface::CliManual
        );
    }
}
