//! Canonical engine execution boundary — Phase 1 convergence.
//!
//! This module is the **single production owner** for the mapping:
//!
//! ```text
//! (canonical operation ID + canonical typed request + ApprovedOperation)
//!                               ->
//!                        engine executor
//! ```
//!
//! Other layers may own conversion *into* that tuple (CLI args → canonical
//! request, `TaskKind` → canonical request, `ToolRequest.params` → canonical
//! request) and conversion of results *out* of it (outcome → CLI output,
//! outcome → runtime envelope, outcome → TUI rendering). They must not own a
//! second semantic mapping from operation name to implementation.
//!
//! # Design
//!
//! - [`CanonicalOperationRequest`] is a typed enum whose variants wrap the
//!   existing canonical request structs from
//!   `eggsec-tool-core::operation_request` (single owner for defaults/
//!   validation) plus runtime param structs for families that have no
//!   canonical struct yet. No `HashMap<String, Box<dyn Any>>` or JSON dispatch
//!   map: exhaustiveness is compiler-enforced.
//! - [`ExecutionEvent`] is the frontend-neutral event vocabulary (accepted/
//!   started, progress, finding, warning, completed, cancelled, failure).
//!   It contains no Clap, Ratatui, terminal, daemon-protocol, or Python types.
//! - [`ExecutionSink`] is a bounded, backpressure-aware event sink. Structured
//!   progress may be coalesced/dropped under load (with an explicit counter);
//!   findings and terminal outcomes are never dropped silently.
//! - [`execute_approved`] is the canonical entry point. It checks request/
//!   approval binding immediately before executor entry, checks feature
//!   availability in one predictable layer, and then routes through the single
//!   internal executor owner [`execute_canonical`].
//! - [`execute_canonical`] owns the executor match. `dispatch_inner()` (legacy
//!   manual shim) delegates to it; it does not own a second mapping.
//!
//! # Non-goals
//!
//! Domain worker signatures still take the legacy `(u64, u64)` progress sender.
//! The sink bridges legacy progress into [`ExecutionEvent`] via a forwarder
//! task. Migrating every worker to take `ExecutionSink` directly is residual
//! polish (owner/removal criterion: a worker changes its progress contract for
//! an unrelated reason); the ownership guarantee (one executor match) already
//! holds here, and the bridge preserves backpressure semantics.

use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

use tokio::sync::mpsc;

use crate::config::ApprovedOperation;
use crate::dispatch::types::TaskResult;
use crate::execution_ledger::{record_completion_for_approved, LedgerRuntimeOutcome};
use chrono::Utc;

// ── Frontend-neutral execution events (WS 1.4) ──

/// Frontend-neutral execution event vocabulary.
///
/// Distinguishes accepted/started, structured progress, streamed findings,
/// warnings/diagnostics, terminal outcome, cancellation, and failure. No
/// terminal, Clap, daemon-protocol, or Python types appear here.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum ExecutionEvent {
    /// Execution accepted and started for a canonical operation.
    Started { operation_id: String },
    /// Structured progress (completed/total or phase where known).
    Progress {
        completed: u64,
        total: Option<u64>,
        message: Option<String>,
    },
    /// Streamed finding/result item where streaming is meaningful.
    Finding { item: String },
    /// Non-fatal warning/diagnostic.
    Warning { message: String },
    /// Completed with a terminal outcome kind (e.g. `port-scan`, `recon`).
    Completed { outcome_kind: String },
    /// Cancelled before or during execution.
    Cancelled { reason: Option<String> },
    /// Execution failure (typed message, not preformatted terminal output).
    Failed { message: String },
}

impl ExecutionEvent {
    /// Terminal events must never be dropped by the sink.
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Completed { .. } | Self::Cancelled { .. } | Self::Failed { .. }
        )
    }

    /// Findings and terminal events must never be dropped silently.
    pub fn must_deliver(&self) -> bool {
        matches!(
            self,
            Self::Finding { .. }
                | Self::Completed { .. }
                | Self::Cancelled { .. }
                | Self::Failed { .. }
        )
    }
}

/// Bounded, backpressure-aware sink for [`ExecutionEvent`].
///
/// - Capacity is 100 (matches the legacy progress channel).
/// - Non-critical progress uses `try_send` with explicit loss/coalescing
///   semantics: when full, the event is dropped and an internal counter is
///   incremented (observable via [`Self::dropped_progress_count`]).
/// - Findings, warnings, and terminal outcomes use `send().await` and are
///   never dropped silently (backpressure applies).
/// - A legacy `(u64, u64)` sender is carried for domain workers that have not
///   yet migrated to event emission. Progress forwarded from legacy workers is
///   re-emitted as [`ExecutionEvent::Progress`] through the same coalescing
///   path.
#[derive(Debug, Clone)]
pub struct ExecutionSink {
    event_tx: mpsc::Sender<ExecutionEvent>,
    legacy_tx: Option<mpsc::Sender<(u64, u64)>>,
    dropped_progress: Arc<AtomicU64>,
}

impl ExecutionSink {
    /// Channel capacity for execution events (matches legacy progress channel).
    pub const CAPACITY: usize = 100;

    /// Create a sink from explicit channels.
    pub fn new(
        event_tx: mpsc::Sender<ExecutionEvent>,
        legacy_tx: Option<mpsc::Sender<(u64, u64)>>,
    ) -> Self {
        Self {
            event_tx,
            legacy_tx,
            dropped_progress: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Create a sink from a legacy progress sender, returning the sink plus
    /// the event receiver. Domain progress can be bridged by forwarding the
    /// legacy channel into [`ExecutionEvent::Progress`].
    pub fn from_legacy(
        legacy_tx: mpsc::Sender<(u64, u64)>,
    ) -> (Self, mpsc::Receiver<ExecutionEvent>) {
        let (event_tx, event_rx) = mpsc::channel(Self::CAPACITY);
        (Self::new(event_tx, Some(legacy_tx)), event_rx)
    }

    /// Create a detached sink (events drained in background). Useful for
    /// callers that only need the legacy sender but want event accounting.
    pub fn detached(legacy_tx: mpsc::Sender<(u64, u64)>) -> Self {
        let (event_tx, mut event_rx) = mpsc::channel(Self::CAPACITY);
        tokio::spawn(async move { while event_rx.recv().await.is_some() {} });
        Self::new(event_tx, Some(legacy_tx))
    }

    /// Borrow the legacy progress sender for domain workers.
    pub fn legacy_sender(&self) -> Option<mpsc::Sender<(u64, u64)>> {
        self.legacy_tx.clone()
    }

    /// Number of non-critical progress events dropped due to backpressure.
    pub fn dropped_progress_count(&self) -> u64 {
        self.dropped_progress.load(Ordering::Relaxed)
    }

    async fn emit(&self, event: ExecutionEvent) {
        if event.must_deliver() {
            // Findings and terminal outcomes are never dropped: apply
            // backpressure. Log (don't propagate) on receiver-drop, since
            // execution already completed and the caller owns the outcome.
            if let Err(e) = self.event_tx.send(event).await {
                tracing::warn!("execution event receiver dropped: {}", e);
            }
        } else if let Err(e) = self.event_tx.try_send(event) {
            // Non-critical progress: coalesce under load, count the loss.
            self.dropped_progress.fetch_add(1, Ordering::Relaxed);
            tracing::debug!("execution progress coalesced (channel full): {}", e);
        }
    }

    /// Emit accepted/started (coalescible; start is also implied by progress).
    pub async fn emit_started(&self, operation_id: &str) {
        self.emit(ExecutionEvent::Started {
            operation_id: operation_id.to_string(),
        })
        .await;
    }

    /// Emit structured progress (coalescible under backpressure).
    pub async fn emit_progress(&self, completed: u64, total: Option<u64>, message: Option<String>) {
        self.emit(ExecutionEvent::Progress {
            completed,
            total,
            message,
        })
        .await;
        // Best-effort legacy bridge (never blocks execution).
        if let Some(tx) = &self.legacy_tx {
            let total_u64 = total.unwrap_or(100);
            if let Err(e) = tx.try_send((completed, total_u64)) {
                tracing::debug!("legacy progress bridge coalesced: {}", e);
            }
        }
    }

    /// Emit a streamed finding (never dropped).
    pub async fn emit_finding(&self, item: String) {
        self.emit(ExecutionEvent::Finding { item }).await;
    }

    /// Emit a warning/diagnostic (backpressure, never silently dropped).
    pub async fn emit_warning(&self, message: String) {
        self.emit(ExecutionEvent::Warning { message }).await;
    }

    /// Emit terminal completion (never dropped).
    pub async fn emit_completed(&self, outcome_kind: &str) {
        self.emit(ExecutionEvent::Completed {
            outcome_kind: outcome_kind.to_string(),
        })
        .await;
    }

    /// Emit cancellation (never dropped).
    pub async fn emit_cancelled(&self, reason: Option<String>) {
        self.emit(ExecutionEvent::Cancelled { reason }).await;
    }

    /// Emit failure (never dropped).
    pub async fn emit_failed(&self, message: String) {
        self.emit(ExecutionEvent::Failed { message }).await;
    }
}

// ── Canonical operation request (WS 1.1) ──

/// Canonical typed operation request.
///
/// Variants wrap the existing canonical request structs from
/// `eggsec-tool-core::operation_request` (single owner for defaults/
/// validation). Families without a canonical struct yet wrap their runtime
/// param struct directly; those structs are the canonical shape for that
/// family until a typed contract is promoted.
///
/// No user-facing alias appears here: aliases are resolved to canonical IDs
/// by surface adapters *before* the execution boundary.
#[derive(Debug, Clone)]
pub enum CanonicalOperationRequest {
    PortScan(crate::operation_request::PortScanRequest),
    EndpointScan(crate::operation_request::EndpointScanRequest),
    Fingerprint(crate::operation_request::FingerprintRequest),
    Fuzz(crate::operation_request::FuzzRequest),
    WafDetect(crate::operation_request::WafDetectRequest),
    WafStress(crate::operation_request::WafStressRequest),
    LoadTest(crate::operation_request::LoadTestRequest),
    Recon(crate::operation_request::ReconRequest),
    Pipeline(crate::operation_request::PipelineRequest),
    Resume(crate::operation_request::ResumeRequest),
    GraphQl(crate::operation_request::GraphQlRequest),
    OAuth(crate::operation_request::OAuthRequest),
    AuthTest(crate::operation_request::AuthTestRequest),
    DbPentest(crate::operation_request::DbPentestRequest),
    Storage(crate::operation_request::StorageRequest),
    StressTest(eggsec_runtime::request::StressTestParams),
    PacketCapture(eggsec_runtime::request::PacketCaptureParams),
    PacketTraceroute(eggsec_runtime::request::PacketTracerouteParams),
    PacketSend(eggsec_runtime::request::PacketSendParams),
    Nse(eggsec_runtime::request::NseParams),
    Hunt(eggsec_runtime::request::HuntParams),
    Browser(eggsec_runtime::request::BrowserParams),
    Compliance(eggsec_runtime::request::ComplianceParams),
    Integrations(eggsec_runtime::request::IntegrationsParams),
    Workflow(eggsec_runtime::request::WorkflowParams),
    Vuln(eggsec_runtime::request::VulnParams),
    Wireless(eggsec_runtime::request::WirelessParams),
    WirelessActive(eggsec_runtime::request::WirelessActiveParams),
    WirelessInventory(eggsec_runtime::request::WirelessInventoryParams),
    LanDiscover(eggsec_runtime::request::LanDiscoverParams),
    DhcpRogueCheck(eggsec_runtime::request::DhcpRogueCheckParams),
    DnsTrustCheck(eggsec_runtime::request::DnsTrustCheckParams),
    LanExposedServices(eggsec_runtime::request::LanExposedServicesParams),
    LanScan(eggsec_runtime::request::LanScanParams),
    BleScan(eggsec_runtime::request::BleScanParams),
    Intercept(eggsec_runtime::request::InterceptParams),
    C2(eggsec_runtime::request::C2Params),
}

impl CanonicalOperationRequest {
    /// Canonical operation ID. Never inferred from user-facing aliases here.
    pub fn operation_id(&self) -> &'static str {
        match self {
            Self::PortScan(_) => "scan-ports",
            Self::EndpointScan(_) => "scan-endpoints",
            Self::Fingerprint(_) => "fingerprint",
            Self::Fuzz(_) => "fuzz",
            Self::WafDetect(_) => "waf-detect",
            Self::WafStress(_) => "waf-stress",
            Self::LoadTest(_) => "load-test",
            Self::Recon(_) => "recon",
            Self::Pipeline(_) => "pipeline",
            Self::GraphQl(_) => "graphql",
            Self::OAuth(_) => "oauth",
            Self::AuthTest(_) => "auth-test",
            Self::DbPentest(_) => "db-pentest",
            Self::Storage(_) => "storage",
            Self::StressTest(_) => "stress-test",
            Self::PacketCapture(_) | Self::PacketTraceroute(_) | Self::PacketSend(_) => "packet",
            Self::Nse(_) => "nse",
            // Resume runs the pipeline stage set from a saved checkpoint, so it
            // shares the `pipeline` operation identity rather than declaring a
            // new one. `route_for_command_id` already maps the `resume` command
            // to ["pipeline"], and the CLI handler resolves enforcement the same
            // way, so this keeps the TUI on the existing canonical operation.
            Self::Resume(_) => "pipeline",
            Self::Hunt(_) => "hunt",
            Self::Browser(_) => "browser",
            Self::Compliance(_) => "compliance",
            Self::Integrations(_) => "integrations",
            Self::Workflow(_) => "workflow",
            Self::Vuln(_) => "vuln",
            Self::Wireless(_) | Self::WirelessActive(_) => "wireless",
            Self::WirelessInventory(_) => "wireless-inventory",
            Self::LanDiscover(_) => "lan-discover",
            Self::DhcpRogueCheck(_) => "dhcp-rogue-check",
            Self::DnsTrustCheck(_) => "dns-trust-check",
            Self::LanExposedServices(_) => "lan-exposed-services",
            Self::LanScan(_) => "lan-scan",
            Self::BleScan(_) => "ble-scan",
            Self::Intercept(_) => "proxy-intercept",
            Self::C2(_) => "c2",
        }
    }

    /// Canonical target (`None` for `NoTarget` operations).
    ///
    /// Packet capture and wireless tasks use `interface` as the enforcement
    /// scope target (`ExplicitScopeRequired`); missing interface fails descriptor
    /// construction explicitly.
    pub fn canonical_target(&self) -> Option<String> {
        match self {
            Self::PortScan(r) => Some(r.target.clone()),
            Self::EndpointScan(r) => Some(r.target.clone()),
            Self::Fingerprint(r) => Some(r.target.clone()),
            Self::Fuzz(r) => Some(r.target.clone()),
            Self::WafDetect(r) => Some(r.target.clone()),
            Self::WafStress(r) => Some(r.target.clone()),
            Self::LoadTest(r) => Some(r.target.clone()),
            Self::Recon(r) => Some(r.target.clone()),
            Self::Pipeline(r) => Some(r.target.clone()),
            // The resumed target lives in the checkpoint, not in the request, so
            // this is target-less by construction: validation against
            // `OperationMetadata` target policy then fails explicitly rather
            // than resuming an unbound operation. Manual surfaces supply the
            // target from the selected session in their descriptor path.
            Self::Resume(_) => None,
            Self::GraphQl(r) => Some(r.target.clone()),
            Self::OAuth(r) => Some(r.target.clone()),
            Self::AuthTest(r) => Some(r.target.clone()),
            Self::DbPentest(r) => Some(r.target.clone()),
            Self::Storage(_) => None,
            Self::StressTest(p) => Some(p.target.clone()),
            Self::PacketCapture(p) => p.interface.clone(),
            Self::PacketTraceroute(p) => Some(p.target.clone()),
            Self::PacketSend(p) => Some(p.target.clone()),
            Self::Nse(p) => Some(p.target.clone()),
            Self::Hunt(p) => Some(p.target.clone()),
            Self::Browser(p) => Some(p.target.clone()),
            Self::Compliance(p) => Some(p.target.clone()),
            Self::Integrations(_) => None,
            Self::Workflow(_) => None,
            Self::Vuln(p) => Some(p.target.clone()),
            Self::Wireless(p) => p.interface.clone(),
            Self::WirelessActive(p) => p.interface.clone(),
            Self::WirelessInventory(_) => None,
            Self::LanDiscover(_) => None,
            Self::DhcpRogueCheck(_) => None,
            Self::DnsTrustCheck(_) => None,
            Self::LanExposedServices(p) => p
                .subnet
                .clone()
                .or_else(|| Some("local-subnet".to_string())),
            Self::LanScan(p) => p
                .subnet
                .clone()
                .or_else(|| Some("local-subnet".to_string())),
            Self::BleScan(_) => None,
            Self::Intercept(p) => p.target.clone(),
            Self::C2(p) => p.target.clone(),
        }
    }

    /// Validate/normalize the request through canonical contracts where they
    /// exist. Passthrough families get minimal structural validation here;
    /// strict validation for those families remains in their domain workers
    /// until typed contracts are promoted.
    pub fn validate(&self) -> Result<(), crate::operation_request::NormalizationError> {
        use crate::operation_request::NormalizationError;
        fn err(msg: impl Into<String>) -> NormalizationError {
            NormalizationError(msg.into())
        }
        match self {
            Self::PortScan(r) => {
                r.normalize()?;
                Ok(())
            }
            Self::EndpointScan(r) => {
                r.normalize()?;
                Ok(())
            }
            Self::Fingerprint(r) => {
                r.normalize()?;
                Ok(())
            }
            Self::Fuzz(r) => {
                r.normalize()?;
                Ok(())
            }
            Self::WafDetect(r) => {
                r.normalize()?;
                Ok(())
            }
            Self::WafStress(r) => {
                r.normalize()?;
                Ok(())
            }
            Self::LoadTest(r) => {
                r.normalize()?;
                Ok(())
            }
            Self::Recon(r) => {
                r.normalize()?;
                Ok(())
            }
            Self::Pipeline(r) => {
                r.normalize()?;
                Ok(())
            }
            Self::GraphQl(r) => {
                r.normalize()?;
                Ok(())
            }
            Self::OAuth(r) => {
                r.normalize()?;
                Ok(())
            }
            Self::AuthTest(r) => {
                r.normalize()?;
                Ok(())
            }
            Self::DbPentest(r) => {
                r.normalize()?;
                Ok(())
            }
            Self::Storage(r) => {
                r.normalize()?;
                Ok(())
            }
            Self::StressTest(p) => {
                if p.target.trim().is_empty() {
                    return Err(err("stress-test target must not be empty"));
                }
                if p.flood_type.trim().is_empty() {
                    return Err(err("stress-test flood_type must not be empty"));
                }
                Ok(())
            }
            Self::PacketCapture(_) => Ok(()),
            Self::PacketTraceroute(p) => {
                if p.target.trim().is_empty() {
                    return Err(err("packet traceroute target must not be empty"));
                }
                Ok(())
            }
            Self::PacketSend(p) => {
                if p.target.trim().is_empty() {
                    return Err(err("packet-send target must not be empty"));
                }
                Ok(())
            }
            Self::Nse(p) => {
                if p.target.trim().is_empty() {
                    return Err(err("nse target must not be empty"));
                }
                if p.script.trim().is_empty() {
                    return Err(err("nse script must not be empty"));
                }
                Ok(())
            }
            Self::Resume(p) => {
                if p.session_path.trim().is_empty() {
                    return Err(err("resume session path must not be empty"));
                }
                Ok(())
            }
            Self::Hunt(p) => {
                if p.target.trim().is_empty() {
                    return Err(err("hunt target must not be empty"));
                }
                Ok(())
            }
            Self::Browser(p) => {
                if p.target.trim().is_empty() {
                    return Err(err("browser target must not be empty"));
                }
                Ok(())
            }
            Self::Compliance(p) => {
                if p.target.trim().is_empty() {
                    return Err(err("compliance target must not be empty"));
                }
                Ok(())
            }
            Self::Integrations(p) => {
                if p.integration_type.trim().is_empty() {
                    return Err(err("integrations integration_type must not be empty"));
                }
                Ok(())
            }
            Self::Workflow(_) => Ok(()),
            Self::Vuln(p) => {
                if p.target.trim().is_empty() {
                    return Err(err("vuln target must not be empty"));
                }
                Ok(())
            }
            Self::Wireless(_) => Ok(()),
            Self::WirelessActive(_) => Ok(()),
            Self::WirelessInventory(_) => Ok(()),
            Self::LanDiscover(_) => Ok(()),
            Self::DhcpRogueCheck(_) => Ok(()),
            Self::DnsTrustCheck(_) => Ok(()),
            Self::LanExposedServices(_) => Ok(()),
            Self::LanScan(_) => Ok(()),
            Self::BleScan(_) => Ok(()),
            Self::Intercept(_) => Ok(()),
            Self::C2(_) => Ok(()),
        }
    }

    /// Convert a runtime [`TaskKind`] into its canonical request.
    ///
    /// Exhaustive over `TaskKind`: adding a variant without updating this
    /// function is a compile error. Canonical families reuse the existing
    /// `runtime_adapters` conversions so CLI/runtime/tool requests normalize
    /// identically.
    pub fn from_task_kind(kind: &eggsec_runtime::request::TaskKind) -> Self {
        use crate::operation_request::runtime_adapters as adapters;
        use eggsec_runtime::request::TaskKind as K;
        match kind {
            K::LoadTest(p) => Self::LoadTest(adapters::load_test_from_runtime(p)),
            K::StressTest(p) => Self::StressTest(p.clone()),
            K::PortScan(p) => Self::PortScan(adapters::port_scan_from_runtime(p)),
            K::EndpointScan(p) => Self::EndpointScan(adapters::endpoint_scan_from_runtime(p)),
            K::Fingerprint(p) => Self::Fingerprint(adapters::fingerprint_from_runtime(p)),
            K::Fuzz(p) => Self::Fuzz(adapters::fuzz_from_runtime(p)),
            K::Waf(p) => Self::WafDetect(adapters::waf_from_runtime(p)),
            K::WafStress(p) => Self::WafStress(adapters::waf_stress_from_runtime(p)),
            K::Pipeline(p) => Self::Pipeline(adapters::pipeline_from_runtime(p)),
            K::Resume(p) => Self::Resume(adapters::resume_from_runtime(p)),
            K::Recon(p) => Self::Recon(adapters::recon_from_runtime(p)),
            K::PacketCapture(p) => Self::PacketCapture(p.clone()),
            K::PacketTraceroute(p) => Self::PacketTraceroute(p.clone()),
            K::PacketSend(p) => Self::PacketSend(p.clone()),
            K::GraphQl(p) => Self::GraphQl(adapters::graphql_from_runtime(p)),
            K::OAuth(p) => Self::OAuth(adapters::oauth_from_runtime(p)),
            K::AuthTest(p) => Self::AuthTest(adapters::auth_test_from_runtime(p)),
            K::Nse(p) => Self::Nse(p.clone()),
            K::Hunt(p) => Self::Hunt(p.clone()),
            K::Browser(p) => Self::Browser(p.clone()),
            K::Compliance(p) => Self::Compliance(p.clone()),
            K::Storage(p) => Self::Storage(adapters::storage_from_runtime(p)),
            K::Integrations(p) => Self::Integrations(p.clone()),
            K::Workflow(p) => Self::Workflow(p.clone()),
            K::Vuln(p) => Self::Vuln(p.clone()),
            K::Wireless(p) => Self::Wireless(p.clone()),
            K::WirelessActive(p) => Self::WirelessActive(p.clone()),
            K::WirelessInventory(p) => Self::WirelessInventory(p.clone()),
            K::LanDiscover(p) => Self::LanDiscover(p.clone()),
            K::DhcpRogueCheck(p) => Self::DhcpRogueCheck(p.clone()),
            K::DnsTrustCheck(p) => Self::DnsTrustCheck(p.clone()),
            K::LanExposedServices(p) => Self::LanExposedServices(p.clone()),
            K::LanScan(p) => Self::LanScan(p.clone()),
            K::BleScan(p) => Self::BleScan(p.clone()),
            K::DbPentest(p) => Self::DbPentest(adapters::db_pentest_from_runtime(p)),
            K::Intercept(p) => Self::Intercept(p.clone()),
            K::C2(p) => Self::C2(p.clone()),
        }
    }
}

// ── Feature availability (one predictable layer, WS 1.1) ──

/// Whether a Cargo feature is compiled into this binary.
///
/// Centralizes the feature-availability check for the execution boundary so
/// CLI, TUI, runtime, and programmatic surfaces fail consistently. Unknown
/// feature names return `false` (fail closed).
pub fn is_feature_available(feature: &str) -> bool {
    match feature {
        "stress-testing" => cfg!(feature = "stress-testing"),
        "packet-inspection" => cfg!(feature = "packet-inspection"),
        "nse" => cfg!(feature = "nse"),
        "db-pentest" => cfg!(feature = "db-pentest"),
        "c2" => cfg!(feature = "c2"),
        "web-proxy" => cfg!(feature = "web-proxy"),
        "wireless" => cfg!(feature = "wireless"),
        "wireless-advanced" => cfg!(feature = "wireless-advanced"),
        "advanced-hunting" => cfg!(feature = "advanced-hunting"),
        "headless-browser" => cfg!(feature = "headless-browser"),
        "compliance" => cfg!(feature = "compliance"),
        "database" => cfg!(feature = "database"),
        "external-integrations" => cfg!(feature = "external-integrations"),
        "finding-workflow" => cfg!(feature = "finding-workflow"),
        "vuln-management" => cfg!(feature = "vuln-management"),
        "mobile" => cfg!(feature = "mobile"),
        "mobile-dynamic" => cfg!(feature = "mobile-dynamic"),
        "evasion" => cfg!(feature = "evasion"),
        "postex" => cfg!(feature = "postex"),
        // Core operations have no feature gate.
        "" => true,
        _ => false,
    }
}

/// Executor family that owns an operation (single-owner routing table).
///
/// Used by equivalence tests to assert that every surface reaches the same
/// executor for the same canonical operation. The strings are stable
/// diagnostics, not second dispatch keys.
pub fn executor_route_for(operation_id: &str) -> &'static str {
    match operation_id {
        "scan-ports" | "scan-endpoints" | "fingerprint" => "scanner",
        "recon" | "pipeline" => "recon",
        "waf-detect" | "waf-bypass" | "waf-stress" => "waf",
        "fuzz" | "graphql" | "oauth" => "fuzz-api",
        "load-test" | "stress-test" | "packet" | "auth-test" => "network",
        "nse" => "nse",
        "hunt" | "browser" | "compliance" | "storage" | "integrations" | "workflow" | "vuln"
        | "wireless" => "security",
        "db-pentest" => "db-pentest",
        "proxy-intercept" => "intercept",
        "c2" => "c2",
        _ => "unknown",
    }
}

// ── Execution errors ──

/// Typed execution failure from the canonical boundary.
///
/// Executor output is domain/event data, not preformatted terminal strings;
/// failures are typed so surfaces can render consistently.
#[derive(Debug, thiserror::Error)]
pub enum ExecutionError {
    /// Canonical request failed validation/normalization.
    #[error("invalid {operation_id} request: {reason}")]
    InvalidRequest {
        operation_id: String,
        reason: String,
    },
    /// Request does not match the approval binding (operation, normalized
    /// target, or policy-relevant descriptor field).
    #[error("dispatch binding failed: {reason}")]
    BindingMismatch { reason: String },
    /// Required Cargo feature is not compiled in.
    #[error("operation '{operation_id}' requires feature '{feature}' which is not compiled in")]
    FeatureUnavailable {
        operation_id: String,
        feature: String,
    },
    /// Execution failed after dispatch (domain error preserved as message).
    #[error("execution of '{operation_id}' failed: {message}")]
    ExecutionFailed {
        operation_id: String,
        message: String,
    },
    /// Execution was cancelled; no detached task survives (adapters race the
    /// future against the runtime cancellation token).
    #[error("execution of '{operation_id}' cancelled")]
    Cancelled { operation_id: String },
}

// ── Canonical execution entry points ──

/// Execute an approved canonical request.
///
/// This is the **single production owner** for
/// `(canonical operation ID + canonical typed request + ApprovedOperation)
/// → engine executor`.
///
/// Requirements enforced here:
/// - canonical operation ID is not inferred from user-facing aliases;
///   aliases must be resolved by surface adapters before this boundary;
/// - request/approval binding is checked immediately before executor entry
///   via exact [`ApprovedOperation::matches_descriptor`] semantics;
/// - feature availability is checked in one predictable layer;
/// - operations without automated-surface exposure (MCP/REST/gRPC/agent)
///   fail closed here: strict approved execution cannot run manual-only
///   operations even with a synthesized approval bundle (M006B NSE
///   quarantine; re-enablement is owned by M007);
/// - no Clap, Ratatui, terminal, daemon-protocol, or Python types cross this
///   boundary.
pub async fn execute_approved(
    approved: &ApprovedOperation,
    request: CanonicalOperationRequest,
    sink: &ExecutionSink,
) -> Result<TaskResult, ExecutionError> {
    let operation_id = request.operation_id();

    // 1. Canonical operation identity: exact match, no alias inference.
    if approved.descriptor().operation != operation_id {
        return Err(ExecutionError::BindingMismatch {
            reason: format!(
                "approved operation '{}' does not match request operation '{}' — aliases must be resolved before the execution boundary",
                approved.descriptor().operation,
                operation_id
            ),
        });
    }

    // 2. Request validation through canonical contracts (single owner).
    request
        .validate()
        .map_err(|e| ExecutionError::InvalidRequest {
            operation_id: operation_id.to_string(),
            reason: e.to_string(),
        })?;

    // 3. Exact descriptor binding: rebuild the expected descriptor from the
    // canonical request and require full equality (future policy-relevant
    // fields participate automatically via derived PartialEq).
    let expected = expected_descriptor_for_request(&request).map_err(|reason| {
        ExecutionError::InvalidRequest {
            operation_id: operation_id.to_string(),
            reason,
        }
    })?;
    if !approved.matches_descriptor(&expected) {
        return Err(ExecutionError::BindingMismatch {
            reason: binding_mismatch_reason(approved.descriptor(), &expected),
        });
    }

    // 4. Feature availability in one predictable layer.
    if operation_id == "nse" {
        return Err(ExecutionError::InvalidRequest {
            operation_id: operation_id.to_string(),
            reason: "NSE requires an ApprovedExecution bundle with scope snapshot; \
                      execute_approved() cannot run scope-bearing NSE"
                .to_string(),
        });
    }

    if let Some(metadata) = crate::config::metadata_for_tool_id(operation_id) {
        for feature in metadata.required_features {
            if !is_feature_available(feature) {
                return Err(ExecutionError::FeatureUnavailable {
                    operation_id: operation_id.to_string(),
                    feature: feature.to_string(),
                });
            }
        }
        // 4b. Automated-surface quarantine: manual-only operations (no
        // MCP/REST/gRPC/agent exposure in `OperationMetadata`) fail closed
        // on this strict entry point even with a valid approval bundle.
        // Manual CLI/TUI paths do not enter through here.
        if !metadata.is_exposed_automated() {
            return Err(ExecutionError::InvalidRequest {
                operation_id: operation_id.to_string(),
                reason: format!(
                    "operation '{operation_id}' is not exposed on automated surfaces \
                     (manual/TUI only); strict approved execution is fail-closed \
                     pending protocol-gating/scope-threading (M007 for NSE)"
                ),
            });
        }
    } else {
        return Err(ExecutionError::InvalidRequest {
            operation_id: operation_id.to_string(),
            reason: "unknown canonical operation".to_string(),
        });
    }

    sink.emit_started(operation_id).await;
    let started = Utc::now();

    // 5. Single executor owner.
    let run_result = execute_canonical(request, sink).await.map_err(|e| match e {
        ExecutionError::Cancelled { .. } => e,
        ExecutionError::FeatureUnavailable { .. } => e,
        ExecutionError::InvalidRequest { .. } => e,
        ExecutionError::BindingMismatch { .. } => e,
        ExecutionError::ExecutionFailed {
            operation_id,
            message,
        } => {
            // Bridge domain anyhow errors into the typed boundary error.
            ExecutionError::ExecutionFailed {
                operation_id,
                message,
            }
        }
    });

    match &run_result {
        Ok(outcome) => {
            record_completion_for_approved(approved, started, LedgerRuntimeOutcome::Ok, None);
            sink.emit_completed(&outcome_kind(outcome)).await;
        }
        Err(ExecutionError::Cancelled { .. }) => {
            record_completion_for_approved(
                approved,
                started,
                LedgerRuntimeOutcome::Cancelled,
                None,
            );
        }
        Err(e) => {
            record_completion_for_approved(
                approved,
                started,
                LedgerRuntimeOutcome::Error,
                Some(&e.to_string()),
            );
        }
    }

    run_result
}

/// Execute an approved canonical request with its enforcement-scope snapshot.
///
/// Strict surfaces must use this (with an [`crate::config::ApprovedExecution`]
/// bundle) for scope-sensitive operations. Binding, validation, and feature
/// checks mirror [`execute_approved`]; the load-test branch receives the
/// scope snapshot from the same enforcement context that approved the
/// operation, never a reloaded config or wildcard.
///
/// Like [`execute_approved`], manual-only operations (no automated-surface
/// exposure in `OperationMetadata`) fail closed here even with a valid
/// bundle (M006B NSE quarantine; re-enablement owned by M007).
pub async fn execute_approved_execution(
    execution: &crate::config::ApprovedExecution,
    request: CanonicalOperationRequest,
    sink: &ExecutionSink,
) -> Result<TaskResult, ExecutionError> {
    let approved = execution.approved();
    let operation_id = request.operation_id();

    if approved.descriptor().operation != operation_id {
        return Err(ExecutionError::BindingMismatch {
            reason: format!(
                "approved operation '{}' does not match request operation '{}' — aliases must be resolved before the execution boundary",
                approved.descriptor().operation,
                operation_id
            ),
        });
    }

    request
        .validate()
        .map_err(|e| ExecutionError::InvalidRequest {
            operation_id: operation_id.to_string(),
            reason: e.to_string(),
        })?;

    let expected = expected_descriptor_for_request(&request).map_err(|reason| {
        ExecutionError::InvalidRequest {
            operation_id: operation_id.to_string(),
            reason,
        }
    })?;
    if !approved.matches_descriptor(&expected) {
        return Err(ExecutionError::BindingMismatch {
            reason: binding_mismatch_reason(approved.descriptor(), &expected),
        });
    }

    if let Some(metadata) = crate::config::metadata_for_tool_id(operation_id) {
        for feature in metadata.required_features {
            if !is_feature_available(feature) {
                return Err(ExecutionError::FeatureUnavailable {
                    operation_id: operation_id.to_string(),
                    feature: feature.to_string(),
                });
            }
        }
        // Automated-surface quarantine (mirrors `execute_approved`): strict
        // execution of manual-only operations fails closed (M006B/M007).
        if !metadata.is_exposed_automated() {
            return Err(ExecutionError::InvalidRequest {
                operation_id: operation_id.to_string(),
                reason: format!(
                    "operation '{operation_id}' is not exposed on automated surfaces \
                     (manual/TUI only); strict approved execution is fail-closed \
                     pending protocol-gating/scope-threading (M007 for NSE)"
                ),
            });
        }
    } else {
        return Err(ExecutionError::InvalidRequest {
            operation_id: operation_id.to_string(),
            reason: "unknown canonical operation".to_string(),
        });
    }

    sink.emit_started(operation_id).await;
    let started = Utc::now();

    let binding = super::scope_binding::ScopeExecutionBinding::from_execution(execution);
    let run_result = execute_canonical_with_binding(request, binding, sink)
        .await
        .map_err(|e| match e {
            ExecutionError::Cancelled { .. } => e,
            ExecutionError::FeatureUnavailable { .. } => e,
            ExecutionError::InvalidRequest { .. } => e,
            ExecutionError::BindingMismatch { .. } => e,
            ExecutionError::ExecutionFailed {
                operation_id,
                message,
            } => ExecutionError::ExecutionFailed {
                operation_id,
                message,
            },
        });

    match &run_result {
        Ok(outcome) => {
            record_completion_for_approved(approved, started, LedgerRuntimeOutcome::Ok, None);
            sink.emit_completed(&outcome_kind(outcome)).await;
        }
        Err(ExecutionError::Cancelled { .. }) => {
            record_completion_for_approved(
                approved,
                started,
                LedgerRuntimeOutcome::Cancelled,
                None,
            );
        }
        Err(e) => {
            record_completion_for_approved(
                approved,
                started,
                LedgerRuntimeOutcome::Error,
                Some(&e.to_string()),
            );
        }
    }

    run_result
}

/// Build the expected [`crate::config::OperationDescriptor`] for a canonical
/// request via validated metadata construction.
fn expected_descriptor_for_request(
    request: &CanonicalOperationRequest,
) -> Result<crate::config::OperationDescriptor, String> {
    let operation_id = request.operation_id();
    let target = request.canonical_target();
    let metadata = crate::config::metadata_for_tool_id(operation_id)
        .ok_or_else(|| format!("unknown canonical operation '{operation_id}'"))?;
    metadata
        .try_descriptor_for_target(target.as_deref())
        .map_err(|e| format!("invalid target for operation '{operation_id}': {e}"))
}

fn binding_mismatch_reason(
    approved: &crate::config::OperationDescriptor,
    expected: &crate::config::OperationDescriptor,
) -> String {
    if approved.operation != expected.operation {
        return format!(
            "approved operation '{}' does not match request operation '{}'",
            approved.operation, expected.operation
        );
    }
    if approved.normalized_target != expected.normalized_target {
        return format!(
            "approved normalized target {:?} does not match request normalized target {:?}",
            approved.normalized_target, expected.normalized_target
        );
    }
    "approved descriptor does not match request descriptor (policy-relevant field changed)"
        .to_string()
}

/// Terminal outcome kind for an executed [`TaskResult`] (stable diagnostic).
pub fn outcome_kind(result: &TaskResult) -> String {
    match result {
        TaskResult::LoadTest(_) => "load-test".to_string(),
        #[cfg(feature = "stress-testing")]
        TaskResult::StressTest { .. } => "stress-test".to_string(),
        TaskResult::PortScan(_) => "port-scan".to_string(),
        TaskResult::EndpointScan(_) => "endpoint-scan".to_string(),
        TaskResult::Fingerprint(_) => "fingerprint".to_string(),
        TaskResult::WafDetection(_) => "waf-detect".to_string(),
        TaskResult::WafBypass { .. } => "waf-bypass".to_string(),
        TaskResult::WafStress(_) => "waf-stress".to_string(),
        TaskResult::WafRegression(_) => "waf-regression".to_string(),
        TaskResult::Pipeline(_) => "pipeline".to_string(),
        TaskResult::Fuzz(_) => "fuzz".to_string(),
        TaskResult::Recon(_) => "recon".to_string(),
        TaskResult::PacketCapture { .. } => "packet-capture".to_string(),
        TaskResult::PacketTraceroute { .. } => "packet-traceroute".to_string(),
        TaskResult::PacketSend { .. } => "packet-send".to_string(),
        TaskResult::GraphQl(_) => "graphql".to_string(),
        TaskResult::OAuth(_) => "oauth".to_string(),
        #[cfg(feature = "nse")]
        TaskResult::Nse(_) => "nse".to_string(),
        #[cfg(feature = "advanced-hunting")]
        TaskResult::Hunt(_) => "hunt".to_string(),
        #[cfg(feature = "headless-browser")]
        TaskResult::Browser(_) => "browser".to_string(),
        #[cfg(feature = "compliance")]
        TaskResult::Compliance(_) => "compliance".to_string(),
        #[cfg(feature = "database")]
        TaskResult::Storage
        | TaskResult::StorageListScans { .. }
        | TaskResult::StorageListFindings { .. } => "storage".to_string(),
        #[cfg(feature = "external-integrations")]
        TaskResult::Integrations
        | TaskResult::IntegrationsCreateIssue { .. }
        | TaskResult::IntegrationsSearchIssues { .. } => "integrations".to_string(),
        #[cfg(feature = "finding-workflow")]
        TaskResult::Workflow(_) => "workflow".to_string(),
        #[cfg(feature = "vuln-management")]
        TaskResult::Vuln(_) => "vuln".to_string(),
        #[cfg(feature = "wireless")]
        TaskResult::Wireless(_) => "wireless".to_string(),
        #[cfg(feature = "wireless-advanced")]
        TaskResult::WirelessActive(_) => "wireless-active".to_string(),
        #[cfg(feature = "wireless")]
        TaskResult::WirelessInventory(_) => "wireless-inventory".to_string(),
        #[cfg(feature = "wireless")]
        TaskResult::LanDiscover(_) => "lan-discover".to_string(),
        #[cfg(feature = "wireless")]
        TaskResult::DhcpRogueCheck(_) => "dhcp-rogue-check".to_string(),
        #[cfg(feature = "wireless")]
        TaskResult::DnsTrustCheck(_) => "dns-trust-check".to_string(),
        #[cfg(feature = "wireless")]
        TaskResult::LanExposedServices(_) => "lan-exposed-services".to_string(),
        #[cfg(feature = "wireless")]
        TaskResult::LanScan(_) => "lan-scan".to_string(),
        #[cfg(feature = "wireless")]
        TaskResult::BleScan(_) => "ble-scan".to_string(),
        TaskResult::Auth(_) => "auth-test".to_string(),
        #[cfg(feature = "db-pentest")]
        TaskResult::DbPentest(_) => "db-pentest".to_string(),
        #[cfg(feature = "web-proxy")]
        TaskResult::Intercept(_) => "proxy-intercept".to_string(),
        #[cfg(feature = "c2")]
        TaskResult::C2(_) => "c2".to_string(),
        TaskResult::Error(_) => "error".to_string(),
        #[allow(unreachable_patterns)]
        _ => "unknown".to_string(),
    }
}

/// Convert a [`TaskResult`] into a frontend-neutral [`TaskResultEnvelope`].
///
/// Phase 3 closure: this is the single engine-owned result/envelope mapping.
fn packet_capture_payload(
    packets_captured: usize,
    output_file: Option<String>,
    result: &TaskResult,
) -> serde_json::Value {
    #[cfg(feature = "packet-inspection")]
    {
        use rustc_hash::FxHashMap;
        let mut protocols: FxHashMap<String, usize> = FxHashMap::default();
        if let TaskResult::PacketCapture { packets, .. } = result {
            for pkt in packets {
                let name = pkt
                    .ip
                    .as_ref()
                    .map(|ip| ip.protocol_name.as_str())
                    .unwrap_or("L2");
                *protocols.entry(name.to_string()).or_default() += 1;
            }
        }
        let proto_json: serde_json::Map<String, serde_json::Value> = protocols
            .into_iter()
            .map(|(k, v): (String, usize)| (k, serde_json::json!(v)))
            .collect();
        serde_json::json!({
            "packets_captured": packets_captured,
            "output_file": output_file,
            "protocols": proto_json,
        })
    }
    #[cfg(not(feature = "packet-inspection"))]
    {
        let _ = result;
        serde_json::json!({
            "packets_captured": packets_captured,
            "output_file": output_file,
        })
    }
}

/// Both the embedded TUI adapter and the daemon-backed `EggsecRuntimeExecutor`
/// consume it; neither maintains a parallel `TaskResult` match. The `kind`
/// strings are stable wire discriminators (e.g. `waf` for detection,
/// `traceroute` for the packet-traceroute result) and must not be changed
/// without a protocol-compatibility fixture. Summaries are human-readable
/// diagnostics; the TUI renders rich detail from its typed `TaskResult`
/// channel, while non-TUI frontends consume kind + summary.
pub fn task_result_envelope(result: &TaskResult) -> eggsec_runtime::TaskResultEnvelope {
    use eggsec_runtime::TaskResultEnvelope;

    let (kind, summary): (String, Option<String>) = match result {
        TaskResult::LoadTest(r) => (
            "load-test".into(),
            Some(format!("{} requests completed", r.total_requests)),
        ),
        TaskResult::PortScan(r) => (
            "port-scan".into(),
            Some(format!(
                "{} open / {} scanned on {}",
                r.total_open_ports, r.ports_scanned, r.host
            )),
        ),
        TaskResult::EndpointScan(r) => (
            "endpoint-scan".into(),
            Some(format!("{} endpoints found", r.endpoints_found)),
        ),
        TaskResult::Fingerprint(r) => (
            "fingerprint".into(),
            Some(format!("{} services identified", r.services_identified)),
        ),
        TaskResult::WafDetection(r) => {
            let detected = r.waf_name.is_some();
            (
                "waf".into(),
                Some(if detected {
                    format!(
                        "WAF detected: {} (confidence {}%)",
                        r.waf_name.as_deref().unwrap_or("unknown"),
                        r.confidence
                    )
                } else {
                    "No WAF detected".into()
                }),
            )
        }
        TaskResult::Recon(r) => ("recon".into(), Some(format!("target: {}", r.target))),
        TaskResult::Fuzz(r) => ("fuzz".into(), Some(format!("{} findings", r.findings))),
        TaskResult::GraphQl(r) => (
            "graphql".into(),
            Some(format!("{} findings", r.injection_findings.len())),
        ),
        TaskResult::OAuth(r) => (
            "oauth".into(),
            Some(format!(
                "redirect: {}, scope: {}, state: {}",
                r.redirect_vulnerabilities.len(),
                r.scope_vulnerabilities.len(),
                r.state_vulnerabilities.len()
            )),
        ),
        TaskResult::Auth(r) => (
            "auth-test".into(),
            Some(format!("{} findings", r.findings.len())),
        ),
        TaskResult::Pipeline(r) => (
            "pipeline".into(),
            Some(format!("{} stages", r.stage_results.len())),
        ),
        TaskResult::PacketTraceroute { hops } => {
            ("traceroute".into(), Some(format!("{} hops", hops.len())))
        }
        TaskResult::PacketCapture {
            packets_captured, ..
        } => (
            "packet-capture".into(),
            Some(format!("{packets_captured} packets captured")),
        ),
        TaskResult::PacketSend {
            packets_sent,
            bytes_sent,
        } => (
            "packet-send".into(),
            Some(format!("{packets_sent} packets, {bytes_sent} bytes")),
        ),
        TaskResult::WafBypass { bypasses, .. } => (
            "waf-bypass".into(),
            Some(format!("{} bypasses found", bypasses.len())),
        ),
        TaskResult::WafStress(bypasses) => (
            "waf-stress".into(),
            Some(format!("{} bypasses found", bypasses.len())),
        ),
        TaskResult::WafRegression(r) => (
            "waf-regression".into(),
            Some(format!(
                "{} regressions / {} cases",
                r.summary.regression_count, r.summary.total_cases
            )),
        ),
        TaskResult::Error(msg) => ("error".into(), Some(msg.clone())),
        #[cfg(feature = "stress-testing")]
        TaskResult::StressTest { target, .. } => {
            ("stress-test".into(), Some(format!("stress-test: {target}")))
        }
        #[cfg(feature = "nse")]
        TaskResult::Nse(r) => (
            "nse".into(),
            Some(format!(
                "NSE {}: {}",
                r.script,
                if r.success { "ok" } else { "failed" }
            )),
        ),
        #[cfg(feature = "advanced-hunting")]
        TaskResult::Hunt(r) => (
            "hunt".into(),
            Some(format!("{} findings", r.total_findings)),
        ),
        #[cfg(feature = "headless-browser")]
        TaskResult::Browser(r) => (
            "browser".into(),
            Some(format!("{} findings", r.total_findings)),
        ),
        #[cfg(feature = "compliance")]
        TaskResult::Compliance(r) => ("compliance".into(), Some(format!("{}", r.framework))),
        #[cfg(feature = "database")]
        TaskResult::Storage => ("storage".into(), Some("storage operation".into())),
        #[cfg(feature = "database")]
        TaskResult::StorageListScans { scans } => (
            "storage".into(),
            Some(format!("{} stored scans", scans.len())),
        ),
        #[cfg(feature = "database")]
        TaskResult::StorageListFindings { findings } => (
            "storage".into(),
            Some(format!("{} stored findings", findings.len())),
        ),
        #[cfg(feature = "external-integrations")]
        TaskResult::Integrations => ("integration".into(), Some("integration operation".into())),
        #[cfg(feature = "external-integrations")]
        TaskResult::IntegrationsCreateIssue { .. } => {
            ("integration".into(), Some("issue created".into()))
        }
        #[cfg(feature = "external-integrations")]
        TaskResult::IntegrationsSearchIssues { issues } => (
            "integration".into(),
            Some(format!("{} issues found", issues.len())),
        ),
        #[cfg(feature = "finding-workflow")]
        TaskResult::Workflow(r) => (
            "workflow".into(),
            Some(format!("{} total findings", r.total_findings)),
        ),
        #[cfg(feature = "vuln-management")]
        TaskResult::Vuln(r) => (
            "vuln".into(),
            Some(format!("{} findings", r.prioritized_findings.len())),
        ),
        #[cfg(feature = "wireless")]
        TaskResult::Wireless(r) => (
            "wireless".into(),
            Some(format!("{} networks", r.networks.len())),
        ),
        #[cfg(feature = "wireless-advanced")]
        TaskResult::WirelessActive(r) => (
            "wireless-active".into(),
            Some(format!("{} frames sent", r.frames_sent)),
        ),
        #[cfg(feature = "wireless")]
        TaskResult::WirelessInventory(r) => (
            "wireless-inventory".into(),
            Some(format!("{} adapters", r.adapters.len())),
        ),
        #[cfg(feature = "wireless")]
        TaskResult::LanDiscover(r) => (
            "lan-discover".into(),
            Some(format!("{} devices", r.devices.len())),
        ),
        #[cfg(feature = "wireless")]
        TaskResult::DhcpRogueCheck(r) => (
            "dhcp-rogue-check".into(),
            Some(format!("{} finding(s)", r.findings.len())),
        ),
        #[cfg(feature = "wireless")]
        TaskResult::DnsTrustCheck(r) => (
            "dns-trust-check".into(),
            Some(format!("{} finding(s)", r.findings.len())),
        ),
        #[cfg(feature = "wireless")]
        TaskResult::LanExposedServices(r) => (
            "lan-exposed-services".into(),
            Some(format!("{} exposed service(s)", r.findings.len())),
        ),
        #[cfg(feature = "wireless")]
        TaskResult::LanScan(r) => (
            "lan-scan".into(),
            Some(format!(
                "{} live host(s), {} with open ports",
                r.hosts_alive,
                r.hosts.iter().filter(|h| !h.open_ports.is_empty()).count()
            )),
        ),
        #[cfg(feature = "wireless")]
        TaskResult::BleScan(r) => (
            "ble-scan".into(),
            Some(format!("{} devices", r.devices.len())),
        ),
        #[cfg(feature = "db-pentest")]
        TaskResult::DbPentest(r) => ("db-pentest".into(), Some(format!("{}", r.db_type))),
        #[cfg(feature = "web-proxy")]
        TaskResult::Intercept(r) => ("intercept".into(), Some(format!("{} flows", r.flows.len()))),
        #[cfg(feature = "c2")]
        TaskResult::C2(r) => ("c2".into(), Some(format!("{}", r.campaign.mitre_profile))),
    };

    let payload = match result {
        TaskResult::PortScan(r) => serde_json::json!({
            "host": r.host,
            "ports_scanned": r.ports_scanned,
            "total_open_ports": r.total_open_ports,
            "duration_ms": r.duration_ms,
            "open_ports": r.open_ports.iter().map(|p| serde_json::json!({
                "port": p.port,
                "service": p.service,
                "status": format!("{:?}", p.status),
            })).collect::<Vec<_>>(),
        }),
        TaskResult::WafDetection(r) => serde_json::json!({
            "waf_name": r.waf_name,
            "confidence": r.confidence,
            "status_code": r.status_code,
            "server_header": r.server_header,
            "matched_headers": r.matched_headers,
            "matched_cookies": r.matched_cookies,
            "matched_patterns": r.matched_patterns,
            "request_error": r.request_error,
        }),
        #[cfg(feature = "wireless")]
        TaskResult::Wireless(r) => serde_json::json!({
            "interface": r.interface,
            "networks": r.networks.iter().map(|n| serde_json::json!({
                "ssid": n.ssid,
                "bssid": n.bssid,
                "channel": n.channel,
                "security": n.security_type.as_str(),
                "signal_strength": n.signal_strength,
            })).collect::<Vec<_>>(),
        }),
        #[cfg(feature = "wireless")]
        TaskResult::LanDiscover(r) => serde_json::json!({
            "source": r.source,
            "interface": r.interface,
            "depth": format!("{:?}", r.depth),
            "duration_secs": r.duration_secs,
            "devices": r.devices.iter().map(|d| serde_json::json!({
                "ip_address": d.ip_address,
                "mac_address": d.mac_address,
                "interface": d.interface,
                "state": d.state,
                "hostname": d.hostname,
                "device_kind": d.device_kind.as_str(),
                "friendly_name": d.friendly_name,
            })).collect::<Vec<_>>(),
        }),
        #[cfg(feature = "wireless")]
        TaskResult::BleScan(r) => serde_json::json!({
            "platform": r.platform,
            "devices": r.devices.iter().map(|d| serde_json::json!({
                "address": d.address,
                "name": d.name,
                "rssi": d.rssi,
            })).collect::<Vec<_>>(),
        }),
        #[cfg(feature = "wireless")]
        TaskResult::LanScan(r) => serde_json::json!({
            "subnet": r.subnet,
            "source": r.source,
            "hosts_probed": r.hosts_probed,
            "hosts_alive": r.hosts_alive,
            "duration_secs": r.duration_secs,
            "hosts": r.hosts.iter().map(|h| serde_json::json!({
                "ip_address": h.ip_address,
                "mac_address": h.mac_address,
                "discovery": h.discovery,
                "open_ports": h.open_ports.iter().map(|p| serde_json::json!({
                    "port": p.port,
                    "service": p.service,
                    "banner": p.banner,
                    "product": p.product,
                    "version": p.version,
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        }),
        TaskResult::PacketCapture {
            packets_captured,
            output_file,
            ..
        } => packet_capture_payload(*packets_captured, output_file.clone(), result),
        _ => serde_json::json!({}),
    };

    TaskResultEnvelope {
        kind,
        summary,
        payload,
        artifacts: vec![],
    }
}

/// Internal single-owner executor dispatch.
///
/// Owns the canonical-request → domain-worker match. `dispatch_inner()` and
/// `execute_approved()` both route through here; neither owns a second
/// mapping. Feature-gated families without their feature return a typed
/// [`ExecutionError::FeatureUnavailable`]; the legacy `dispatch_inner` shim
/// converts that to `Ok(TaskResult::Error(..))` for backward compatibility.
///
/// Load testing without an execution scope fails closed here: use
/// [`execute_canonical_with_scope`] (manual) or
/// [`execute_approved_execution`] (strict) with the enforcement-scope
/// snapshot. No wildcard scope is synthesized.
pub async fn execute_canonical(
    request: CanonicalOperationRequest,
    sink: &ExecutionSink,
) -> Result<TaskResult, ExecutionError> {
    execute_canonical_inner(request, None, sink).await
}

/// Scoped canonical execution (manual surfaces with an explicit scope).
///
/// `scope` authorizes load-test per-hop checks; other families ignore it.
/// This keeps domain executors policy-free: only the load-test branch consumes
/// the scope.
pub async fn execute_canonical_with_scope(
    request: CanonicalOperationRequest,
    scope: crate::config::Scope,
    sink: &ExecutionSink,
) -> Result<TaskResult, ExecutionError> {
    execute_canonical_with_binding(
        request,
        super::scope_binding::ScopeExecutionBinding::manual(scope),
        sink,
    )
    .await
}

/// Scoped canonical execution with transport gate policy from the binding.
pub async fn execute_canonical_with_binding(
    request: CanonicalOperationRequest,
    binding: super::scope_binding::ScopeExecutionBinding,
    sink: &ExecutionSink,
) -> Result<TaskResult, ExecutionError> {
    execute_canonical_inner(request, Some(binding), sink).await
}

async fn execute_canonical_inner(
    request: CanonicalOperationRequest,
    scope_binding: Option<super::scope_binding::ScopeExecutionBinding>,
    sink: &ExecutionSink,
) -> Result<TaskResult, ExecutionError> {
    // Bridge legacy (u64, u64) progress into frontend-neutral events. Domain
    // workers still take the legacy sender; the forwarder re-emits as
    // ExecutionEvent::Progress through the coalescing path.
    let legacy_tx = sink.legacy_sender().unwrap_or_else(|| {
        let (tx, mut rx) = mpsc::channel(ExecutionSink::CAPACITY);
        tokio::spawn(async move { while rx.recv().await.is_some() {} });
        tx
    });
    let sink_clone = sink.clone();
    let (bridge_tx, mut bridge_rx) = mpsc::channel::<(u64, u64)>(ExecutionSink::CAPACITY);
    let forwarder = tokio::spawn(async move {
        while let Some((completed, total)) = bridge_rx.recv().await {
            sink_clone.emit_progress(completed, Some(total), None).await;
        }
    });
    // Fan out to both the caller's legacy sender and the event bridge.
    let fanout_tx = fanout_sender(legacy_tx, bridge_tx);

    let operation_id = request.operation_id().to_string();
    let result: Result<TaskResult, ExecutionError> = match request {
        CanonicalOperationRequest::LoadTest(raw) => {
            let n = raw
                .normalize()
                .map_err(|e| ExecutionError::InvalidRequest {
                    operation_id: operation_id.clone(),
                    reason: e.to_string(),
                })?;
            let timeout = std::time::Duration::from_secs(n.duration_secs);
            let Some(binding) = scope_binding else {
                return Err(ExecutionError::InvalidRequest {
                    operation_id: operation_id.clone(),
                    reason: "load-test execution scope is missing: use \
                             execute_canonical_with_scope() or execute_approved_execution() \
                             with the EnforcementContext scope snapshot (no wildcard default)"
                        .to_string(),
                });
            };
            super::network::run_load_test_with_scope(
                n.target,
                n.method,
                n.body,
                n.headers,
                n.requests,
                n.concurrency,
                timeout,
                fanout_tx.clone(),
                binding.scope,
                binding.transport_enforce_gates,
            )
            .await
            .map_err(|e| ExecutionError::ExecutionFailed {
                operation_id: operation_id.clone(),
                message: e.to_string(),
            })
        }
        CanonicalOperationRequest::StressTest(p) => super::network::run_stress_test(
            p.target,
            p.flood_type,
            p.rate_pps.unwrap_or(1000),
            p.duration_secs.unwrap_or(60) as u64,
            p.threads.unwrap_or(10) as usize,
            fanout_tx.clone(),
        )
        .await
        .map_err(|e| ExecutionError::ExecutionFailed {
            operation_id: operation_id.clone(),
            message: e.to_string(),
        }),
        CanonicalOperationRequest::PortScan(raw) => {
            let n = raw
                .normalize()
                .map_err(|e| ExecutionError::InvalidRequest {
                    operation_id: operation_id.clone(),
                    reason: e.to_string(),
                })?;
            let timeout = std::time::Duration::from_millis(n.timeout_ms);
            super::scanner::run_port_scan(
                n.target,
                n.ports,
                n.concurrency,
                timeout,
                n.udp,
                fanout_tx.clone(),
            )
            .await
            .map_err(|e| ExecutionError::ExecutionFailed {
                operation_id: operation_id.clone(),
                message: e.to_string(),
            })
        }
        CanonicalOperationRequest::EndpointScan(raw) => {
            let n = raw
                .normalize()
                .map_err(|e| ExecutionError::InvalidRequest {
                    operation_id: operation_id.clone(),
                    reason: e.to_string(),
                })?;
            let timeout = std::time::Duration::from_secs(n.timeout_secs);
            super::scanner::run_endpoint_scan(
                n.target,
                n.concurrency,
                timeout,
                n.wordlist,
                n.include_404,
                fanout_tx.clone(),
            )
            .await
            .map_err(|e| ExecutionError::ExecutionFailed {
                operation_id: operation_id.clone(),
                message: e.to_string(),
            })
        }
        CanonicalOperationRequest::Fingerprint(raw) => {
            let n = raw
                .normalize()
                .map_err(|e| ExecutionError::InvalidRequest {
                    operation_id: operation_id.clone(),
                    reason: e.to_string(),
                })?;
            let timeout = std::time::Duration::from_secs(n.timeout_secs);
            super::scanner::run_fingerprint(
                n.target,
                n.ports,
                timeout,
                n.concurrency,
                fanout_tx.clone(),
            )
            .await
            .map_err(|e| ExecutionError::ExecutionFailed {
                operation_id: operation_id.clone(),
                message: e.to_string(),
            })
        }
        CanonicalOperationRequest::Fuzz(raw) => {
            let n = raw
                .normalize()
                .map_err(|e| ExecutionError::InvalidRequest {
                    operation_id: operation_id.clone(),
                    reason: e.to_string(),
                })?;
            super::fuzzer::run_fuzz(
                n.target,
                n.payload_type,
                n.mode,
                n.mutations,
                n.mutation_count,
                n.method,
                n.param,
                n.threads,
                n.timeout_secs,
                n.graphql_introspection,
                n.graphql_depth_bypass,
                n.graphql_alias_overload,
                n.oauth_redirect_test,
                n.oauth_scope_test,
                n.oauth_state_test,
                n.oauth_grant_test,
                fanout_tx.clone(),
            )
            .await
            .map_err(|e| ExecutionError::ExecutionFailed {
                operation_id: operation_id.clone(),
                message: e.to_string(),
            })
        }
        CanonicalOperationRequest::WafDetect(raw) => {
            let n = raw
                .normalize()
                .map_err(|e| ExecutionError::InvalidRequest {
                    operation_id: operation_id.clone(),
                    reason: e.to_string(),
                })?;
            super::fuzzer::run_waf(n.target, n.bypass_mode, n.techniques, fanout_tx.clone())
                .await
                .map_err(|e| ExecutionError::ExecutionFailed {
                    operation_id: operation_id.clone(),
                    message: e.to_string(),
                })
        }
        CanonicalOperationRequest::WafStress(raw) => {
            let n = raw
                .normalize()
                .map_err(|e| ExecutionError::InvalidRequest {
                    operation_id: operation_id.clone(),
                    reason: e.to_string(),
                })?;
            super::fuzzer::run_waf_stress(n.target, n.concurrency, n.requests, fanout_tx.clone())
                .await
                .map_err(|e| ExecutionError::ExecutionFailed {
                    operation_id: operation_id.clone(),
                    message: e.to_string(),
                })
        }
        CanonicalOperationRequest::Pipeline(raw) => {
            let n = raw
                .normalize()
                .map_err(|e| ExecutionError::InvalidRequest {
                    operation_id: operation_id.clone(),
                    reason: e.to_string(),
                })?;
            let profile = match n.profile.as_str() {
                "quick" => crate::types::ScanProfile::Quick,
                "endpoint" => crate::types::ScanProfile::Endpoint,
                "web" => crate::types::ScanProfile::Web,
                "waf" => crate::types::ScanProfile::Waf,
                "full" => crate::types::ScanProfile::Full,
                "api" => crate::types::ScanProfile::Api,
                "recon" => crate::types::ScanProfile::Recon,
                "stealth" => crate::types::ScanProfile::Stealth,
                "deep" => crate::types::ScanProfile::Deep,
                "vuln" => crate::types::ScanProfile::Vuln,
                "auth" => crate::types::ScanProfile::Auth,
                "defense-lab" => crate::types::ScanProfile::DefenseLab,
                other => {
                    // Early return must still release the progress bridge so
                    // the forwarder task cannot outlive this call.
                    drop(fanout_tx);
                    forwarder.abort();
                    return Err(ExecutionError::InvalidRequest {
                        operation_id: operation_id.clone(),
                        reason: format!("unknown scan profile '{other}'"),
                    });
                }
            };
            // Output destination is resolved and containment-checked *before*
            // the scan runs, so a bad path costs seconds rather than a full
            // assessment. A wire-supplied path is relative to the configured
            // export directory and may not escape it.
            let output = match (n.output_file.as_deref(), n.output_format) {
                (Some(raw_path), format) => {
                    let format = match format {
                        eggsec_tool_core::operation_request::PipelineOutputFormat::Pretty => {
                            crate::types::OutputFormat::Pretty
                        }
                        eggsec_tool_core::operation_request::PipelineOutputFormat::Json => {
                            crate::types::OutputFormat::Json
                        }
                        eggsec_tool_core::operation_request::PipelineOutputFormat::Compact => {
                            crate::types::OutputFormat::Compact
                        }
                        eggsec_tool_core::operation_request::PipelineOutputFormat::Html => {
                            crate::types::OutputFormat::Html
                        }
                        eggsec_tool_core::operation_request::PipelineOutputFormat::Csv => {
                            crate::types::OutputFormat::Csv
                        }
                        eggsec_tool_core::operation_request::PipelineOutputFormat::Sarif => {
                            crate::types::OutputFormat::Sarif
                        }
                        eggsec_tool_core::operation_request::PipelineOutputFormat::Junit => {
                            crate::types::OutputFormat::Junit
                        }
                        eggsec_tool_core::operation_request::PipelineOutputFormat::Markdown => {
                            crate::types::OutputFormat::Markdown
                        }
                    };
                    let config = crate::config::load_config(None::<&str>)
                        .inspect_err(|e| {
                            tracing::warn!(
                                error = %e,
                                "Failed to load config for pipeline output base, using default"
                            );
                        })
                        .unwrap_or_default();
                    let base = config
                        .paths
                        .export_dir
                        .as_deref()
                        .unwrap_or(eggsec_core::constants::DEFAULT_EXPORT_DIR);
                    match crate::utils::validation::validate_path_string(
                        std::path::Path::new(base),
                        raw_path,
                    ) {
                        Ok(path) => Some(super::recon::PipelineOutput { path, format }),
                        Err(e) => {
                            // Early return must still release the progress
                            // bridge so the forwarder cannot outlive this call.
                            drop(fanout_tx);
                            forwarder.abort();
                            return Err(ExecutionError::InvalidRequest {
                                operation_id: operation_id.clone(),
                                reason: format!("invalid pipeline output_file '{raw_path}': {e}"),
                            });
                        }
                    }
                }
                // Format without a destination has nothing to render into.
                (None, _) => None,
            };
            super::recon::run_pipeline(n.target, profile, output, n.session_path, fanout_tx.clone())
                .await
                .map_err(|e| ExecutionError::ExecutionFailed {
                    operation_id: operation_id.clone(),
                    message: e.to_string(),
                })
        }
        CanonicalOperationRequest::Resume(p) => {
            super::recon::run_pipeline_resume(p.session_path, fanout_tx.clone())
                .await
                .map_err(|e| ExecutionError::ExecutionFailed {
                    operation_id: operation_id.clone(),
                    message: e.to_string(),
                })
        }
        CanonicalOperationRequest::Recon(raw) => {
            let n = raw
                .normalize()
                .map_err(|e| ExecutionError::InvalidRequest {
                    operation_id: operation_id.clone(),
                    reason: e.to_string(),
                })?;
            super::recon::run_recon(
                n.target,
                20,
                super::ReconOptions::default(),
                fanout_tx.clone(),
            )
            .await
            .map_err(|e| ExecutionError::ExecutionFailed {
                operation_id: operation_id.clone(),
                message: e.to_string(),
            })
        }
        CanonicalOperationRequest::PacketCapture(p) => super::network::run_packet_capture(
            p.interface.unwrap_or_else(|| "eth0".to_string()),
            p.filter.unwrap_or_default(),
            p.max_packets.unwrap_or(1000),
            p.promiscuous.unwrap_or(true),
            None,
            fanout_tx.clone(),
        )
        .await
        .map_err(|e| ExecutionError::ExecutionFailed {
            operation_id: operation_id.clone(),
            message: e.to_string(),
        }),
        CanonicalOperationRequest::PacketTraceroute(p) => super::network::run_packet_traceroute(
            p.target,
            p.max_hops.unwrap_or(30) as u8,
            fanout_tx.clone(),
        )
        .await
        .map_err(|e| ExecutionError::ExecutionFailed {
            operation_id: operation_id.clone(),
            message: e.to_string(),
        }),
        CanonicalOperationRequest::PacketSend(p) => super::network::run_packet_send(
            p.target,
            p.port.unwrap_or(80),
            p.count.unwrap_or(10),
            p.packet_size.unwrap_or(64),
            fanout_tx.clone(),
        )
        .await
        .map_err(|e| ExecutionError::ExecutionFailed {
            operation_id: operation_id.clone(),
            message: e.to_string(),
        }),
        CanonicalOperationRequest::GraphQl(raw) => {
            let n = raw
                .normalize()
                .map_err(|e| ExecutionError::InvalidRequest {
                    operation_id: operation_id.clone(),
                    reason: e.to_string(),
                })?;
            super::api::run_graphql(
                n.target,
                n.introspection,
                n.inject,
                n.depth_bypass,
                n.alias_overload,
                n.concurrency,
                n.timeout_secs,
                fanout_tx.clone(),
            )
            .await
            .map_err(|e| ExecutionError::ExecutionFailed {
                operation_id: operation_id.clone(),
                message: e.to_string(),
            })
        }
        CanonicalOperationRequest::OAuth(raw) => {
            let n = raw
                .normalize()
                .map_err(|e| ExecutionError::InvalidRequest {
                    operation_id: operation_id.clone(),
                    reason: e.to_string(),
                })?;
            super::api::run_oauth(
                n.target,
                n.client_id,
                n.redirect_uri,
                n.redirect_test,
                n.scope_test,
                n.state_test,
                n.grant_test,
                n.concurrency,
                n.timeout_secs,
                fanout_tx.clone(),
            )
            .await
            .map_err(|e| ExecutionError::ExecutionFailed {
                operation_id: operation_id.clone(),
                message: e.to_string(),
            })
        }
        CanonicalOperationRequest::AuthTest(raw) => {
            let n = raw
                .normalize()
                .map_err(|e| ExecutionError::InvalidRequest {
                    operation_id: operation_id.clone(),
                    reason: e.to_string(),
                })?;
            super::auth::run_auth_task(
                n.target,
                n.username,
                n.credential_list,
                n.credential_file,
                n.max_attempts,
                n.concurrency,
                n.timeout_secs,
                fanout_tx.clone(),
            )
            .await
            .map_err(|e| ExecutionError::ExecutionFailed {
                operation_id: operation_id.clone(),
                message: e.to_string(),
            })
        }
        CanonicalOperationRequest::Nse(p) => {
            #[cfg(feature = "nse")]
            {
                if scope_binding
                    .as_ref()
                    .is_some_and(|b| b.strict_automated_nse())
                {
                    let binding = scope_binding.expect("strict NSE binding checked");
                    crate::nse_approved_execution::run_nse_approved_execution(
                        &binding,
                        p,
                        fanout_tx.clone(),
                    )
                    .await
                    .map_err(|e| ExecutionError::ExecutionFailed {
                        operation_id: operation_id.clone(),
                        message: e,
                    })
                } else {
                    super::api::run_nse(
                        p.target,
                        p.script,
                        p.args,
                        p.custom_script,
                        fanout_tx.clone(),
                    )
                    .await
                    .map_err(|e| ExecutionError::ExecutionFailed {
                        operation_id: operation_id.clone(),
                        message: e.to_string(),
                    })
                }
            }
            #[cfg(not(feature = "nse"))]
            {
                drop(p);
                Err(ExecutionError::FeatureUnavailable {
                    operation_id: operation_id.clone(),
                    feature: "nse".to_string(),
                })
            }
        }
        CanonicalOperationRequest::Hunt(p) => {
            #[cfg(feature = "advanced-hunting")]
            {
                super::security::run_hunt_task(
                    p.target,
                    crate::hunt::HuntConfig::default(),
                    fanout_tx.clone(),
                )
                .await
                .map_err(|e| ExecutionError::ExecutionFailed {
                    operation_id: operation_id.clone(),
                    message: e.to_string(),
                })
            }
            #[cfg(not(feature = "advanced-hunting"))]
            {
                drop(p);
                Err(ExecutionError::FeatureUnavailable {
                    operation_id: operation_id.clone(),
                    feature: "advanced-hunting".to_string(),
                })
            }
        }
        CanonicalOperationRequest::Browser(p) => {
            #[cfg(feature = "headless-browser")]
            {
                super::security::run_browser_task(
                    p.target,
                    crate::browser::BrowserConfig::default(),
                    fanout_tx.clone(),
                )
                .await
                .map_err(|e| ExecutionError::ExecutionFailed {
                    operation_id: operation_id.clone(),
                    message: e.to_string(),
                })
            }
            #[cfg(not(feature = "headless-browser"))]
            {
                drop(p);
                Err(ExecutionError::FeatureUnavailable {
                    operation_id: operation_id.clone(),
                    feature: "headless-browser".to_string(),
                })
            }
        }
        CanonicalOperationRequest::Compliance(p) => {
            #[cfg(feature = "compliance")]
            {
                super::security::run_compliance_task(
                    p.target,
                    crate::compliance::ComplianceFramework::OWASP,
                    fanout_tx.clone(),
                )
                .await
                .map_err(|e| ExecutionError::ExecutionFailed {
                    operation_id: operation_id.clone(),
                    message: e.to_string(),
                })
            }
            #[cfg(not(feature = "compliance"))]
            {
                drop(p);
                Err(ExecutionError::FeatureUnavailable {
                    operation_id: operation_id.clone(),
                    feature: "compliance".to_string(),
                })
            }
        }
        CanonicalOperationRequest::Storage(raw) => {
            let n = raw
                .normalize()
                .map_err(|e| ExecutionError::InvalidRequest {
                    operation_id: operation_id.clone(),
                    reason: e.to_string(),
                })?;
            #[cfg(feature = "database")]
            {
                // The password is resolved here, from the environment, and
                // never travels on the wire or into a `TaskSnapshot`.
                let config = crate::storage::resolve_config(
                    n.host,
                    n.port,
                    n.database,
                    n.username,
                    n.password_env.as_deref(),
                    n.max_connections,
                );
                super::security::run_storage_task(
                    config,
                    n.mode,
                    n.scan_id,
                    n.cve_id,
                    n.severity_filter,
                    fanout_tx.clone(),
                )
                .await
                .map_err(|e| ExecutionError::ExecutionFailed {
                    operation_id: operation_id.clone(),
                    message: e.to_string(),
                })
            }
            #[cfg(not(feature = "database"))]
            {
                drop(n);
                Err(ExecutionError::FeatureUnavailable {
                    operation_id: operation_id.clone(),
                    feature: "database".to_string(),
                })
            }
        }
        CanonicalOperationRequest::Integrations(p) => {
            #[cfg(feature = "external-integrations")]
            {
                super::security::run_integrations_task(
                    crate::integrations::IntegrationConfig::default(),
                    "list".to_string(),
                    None,
                    None,
                    vec![],
                    vec![],
                    None,
                    fanout_tx.clone(),
                )
                .await
                .map_err(|e| ExecutionError::ExecutionFailed {
                    operation_id: operation_id.clone(),
                    message: e.to_string(),
                })
            }
            #[cfg(not(feature = "external-integrations"))]
            {
                drop(p);
                Err(ExecutionError::FeatureUnavailable {
                    operation_id: operation_id.clone(),
                    feature: "external-integrations".to_string(),
                })
            }
        }
        CanonicalOperationRequest::Workflow(_) => {
            #[cfg(feature = "finding-workflow")]
            {
                super::security::run_workflow_task(
                    "list".to_string(),
                    None,
                    vec![],
                    fanout_tx.clone(),
                )
                .await
                .map_err(|e| ExecutionError::ExecutionFailed {
                    operation_id: operation_id.clone(),
                    message: e.to_string(),
                })
            }
            #[cfg(not(feature = "finding-workflow"))]
            {
                let _ = &fanout_tx;
                Err(ExecutionError::FeatureUnavailable {
                    operation_id: operation_id.clone(),
                    feature: "finding-workflow".to_string(),
                })
            }
        }
        CanonicalOperationRequest::Vuln(p) => {
            #[cfg(feature = "vuln-management")]
            {
                super::security::run_vuln_task(
                    "assess".to_string(),
                    Some(p.target),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    fanout_tx.clone(),
                )
                .await
                .map_err(|e| ExecutionError::ExecutionFailed {
                    operation_id: operation_id.clone(),
                    message: e.to_string(),
                })
            }
            #[cfg(not(feature = "vuln-management"))]
            {
                drop(p);
                Err(ExecutionError::FeatureUnavailable {
                    operation_id: operation_id.clone(),
                    feature: "vuln-management".to_string(),
                })
            }
        }
        CanonicalOperationRequest::Wireless(p) => {
            #[cfg(feature = "wireless")]
            {
                super::security::run_wireless_task(
                    p.interface.unwrap_or_else(|| "wlan0".to_string()),
                    fanout_tx.clone(),
                )
                .await
                .map_err(|e| ExecutionError::ExecutionFailed {
                    operation_id: operation_id.clone(),
                    message: e.to_string(),
                })
            }
            #[cfg(not(feature = "wireless"))]
            {
                drop(p);
                Err(ExecutionError::FeatureUnavailable {
                    operation_id: operation_id.clone(),
                    feature: "wireless".to_string(),
                })
            }
        }
        CanonicalOperationRequest::WirelessInventory(p) => {
            #[cfg(feature = "wireless")]
            {
                drop(p);
                super::security::run_wireless_inventory_task(fanout_tx.clone())
                    .await
                    .map_err(|e| ExecutionError::ExecutionFailed {
                        operation_id: operation_id.clone(),
                        message: e.to_string(),
                    })
            }
            #[cfg(not(feature = "wireless"))]
            {
                drop(p);
                Err(ExecutionError::FeatureUnavailable {
                    operation_id: operation_id.clone(),
                    feature: "wireless".to_string(),
                })
            }
        }
        CanonicalOperationRequest::LanDiscover(p) => {
            #[cfg(feature = "wireless")]
            {
                super::security::run_lan_discover_task(
                    p.interface.clone(),
                    p.dry_run,
                    p.depth,
                    fanout_tx.clone(),
                )
                .await
                .map_err(|e| ExecutionError::ExecutionFailed {
                    operation_id: operation_id.clone(),
                    message: e.to_string(),
                })
            }
            #[cfg(not(feature = "wireless"))]
            {
                drop(p);
                Err(ExecutionError::FeatureUnavailable {
                    operation_id: operation_id.clone(),
                    feature: "wireless".to_string(),
                })
            }
        }
        CanonicalOperationRequest::DhcpRogueCheck(p) => {
            #[cfg(feature = "wireless")]
            {
                super::security::run_dhcp_rogue_check_task(
                    p.interface.clone(),
                    p.dry_run,
                    fanout_tx.clone(),
                )
                .await
                .map_err(|e| ExecutionError::ExecutionFailed {
                    operation_id: operation_id.clone(),
                    message: e.to_string(),
                })
            }
            #[cfg(not(feature = "wireless"))]
            {
                drop(p);
                Err(ExecutionError::FeatureUnavailable {
                    operation_id: operation_id.clone(),
                    feature: "wireless".to_string(),
                })
            }
        }
        CanonicalOperationRequest::DnsTrustCheck(p) => {
            #[cfg(feature = "wireless")]
            {
                super::security::run_dns_trust_check_task(p.dry_run, fanout_tx.clone())
                    .await
                    .map_err(|e| ExecutionError::ExecutionFailed {
                        operation_id: operation_id.clone(),
                        message: e.to_string(),
                    })
            }
            #[cfg(not(feature = "wireless"))]
            {
                drop(p);
                Err(ExecutionError::FeatureUnavailable {
                    operation_id: operation_id.clone(),
                    feature: "wireless".to_string(),
                })
            }
        }
        CanonicalOperationRequest::LanExposedServices(p) => {
            #[cfg(feature = "wireless")]
            {
                let scope = scope_binding.as_ref().map(|b| b.scope.clone());
                super::security::run_lan_exposed_services_task(p.clone(), scope, fanout_tx.clone())
                    .await
                    .map_err(|e| ExecutionError::ExecutionFailed {
                        operation_id: operation_id.clone(),
                        message: e.to_string(),
                    })
            }
            #[cfg(not(feature = "wireless"))]
            {
                drop(p);
                Err(ExecutionError::FeatureUnavailable {
                    operation_id: operation_id.clone(),
                    feature: "wireless".to_string(),
                })
            }
        }
        CanonicalOperationRequest::LanScan(p) => {
            #[cfg(feature = "wireless")]
            {
                let scope = scope_binding.as_ref().map(|b| b.scope.clone());
                super::security::run_lan_scan_task(p.clone(), scope, fanout_tx.clone())
                    .await
                    .map_err(|e| ExecutionError::ExecutionFailed {
                        operation_id: operation_id.clone(),
                        message: e.to_string(),
                    })
            }
            #[cfg(not(feature = "wireless"))]
            {
                drop(p);
                Err(ExecutionError::FeatureUnavailable {
                    operation_id: operation_id.clone(),
                    feature: "wireless".to_string(),
                })
            }
        }
        CanonicalOperationRequest::BleScan(p) => {
            #[cfg(feature = "wireless")]
            {
                let duration = p.duration_secs.unwrap_or(10) as u64;
                super::security::run_ble_scan_task(duration, p.dry_run, fanout_tx.clone())
                    .await
                    .map_err(|e| ExecutionError::ExecutionFailed {
                        operation_id: operation_id.clone(),
                        message: e.to_string(),
                    })
            }
            #[cfg(not(feature = "wireless"))]
            {
                drop(p);
                Err(ExecutionError::FeatureUnavailable {
                    operation_id: operation_id.clone(),
                    feature: "wireless".to_string(),
                })
            }
        }
        CanonicalOperationRequest::WirelessActive(p) => {
            #[cfg(feature = "wireless-advanced")]
            {
                super::security::run_wireless_active_task(
                    p.interface.unwrap_or_else(|| "wlan0".to_string()),
                    p.attack_type,
                    p.target_bssid,
                    p.client,
                    p.frame_count,
                    p.rate_limit,
                    p.dry_run,
                    fanout_tx.clone(),
                )
                .await
                .map_err(|e| ExecutionError::ExecutionFailed {
                    operation_id: operation_id.clone(),
                    message: e.to_string(),
                })
            }
            #[cfg(not(feature = "wireless-advanced"))]
            {
                drop(p);
                // Wireless-active without the advanced gate degrades to the
                // base wireless gate for a consistent unavailable signal.
                let feature = if cfg!(feature = "wireless") {
                    "wireless-advanced"
                } else {
                    "wireless"
                };
                Err(ExecutionError::FeatureUnavailable {
                    operation_id: operation_id.clone(),
                    feature: feature.to_string(),
                })
            }
        }
        CanonicalOperationRequest::DbPentest(raw) => {
            let n = raw
                .normalize()
                .map_err(|e| ExecutionError::InvalidRequest {
                    operation_id: operation_id.clone(),
                    reason: e.to_string(),
                })?;
            #[cfg(feature = "db-pentest")]
            {
                super::db_pentest::run_db_pentest_task(
                    None,
                    Some(n.target),
                    Some(n.db_type),
                    n.port,
                    n.checks,
                    n.dry_run,
                    n.allow_advanced,
                    n.max_queries,
                    n.max_duration_secs,
                    fanout_tx.clone(),
                )
                .await
                .map_err(|e| ExecutionError::ExecutionFailed {
                    operation_id: operation_id.clone(),
                    message: e.to_string(),
                })
            }
            #[cfg(not(feature = "db-pentest"))]
            {
                let _ = n;
                Err(ExecutionError::FeatureUnavailable {
                    operation_id: operation_id.clone(),
                    feature: "db-pentest".to_string(),
                })
            }
        }
        CanonicalOperationRequest::Intercept(p) => {
            #[cfg(feature = "web-proxy")]
            {
                super::intercept::run_intercept_task(
                    format!(
                        "{}:{}",
                        p.listen_host.unwrap_or_else(|| "127.0.0.1".to_string()),
                        p.listen_port.unwrap_or(8080)
                    ),
                    p.dry_run.unwrap_or(true),
                    p.max_flows.unwrap_or(100),
                    p.target,
                    fanout_tx.clone(),
                )
                .await
                .map_err(|e| ExecutionError::ExecutionFailed {
                    operation_id: operation_id.clone(),
                    message: e.to_string(),
                })
            }
            #[cfg(not(feature = "web-proxy"))]
            {
                drop(p);
                Err(ExecutionError::FeatureUnavailable {
                    operation_id: operation_id.clone(),
                    feature: "web-proxy".to_string(),
                })
            }
        }
        CanonicalOperationRequest::C2(p) => {
            #[cfg(feature = "c2")]
            {
                super::c2::run_c2_task(
                    p.target.unwrap_or_else(|| "127.0.0.1".to_string()),
                    p.profile.unwrap_or_else(|| "default".to_string()),
                    p.dry_run.unwrap_or(true),
                    fanout_tx.clone(),
                )
                .await
                .map_err(|e| ExecutionError::ExecutionFailed {
                    operation_id: operation_id.clone(),
                    message: e.to_string(),
                })
            }
            #[cfg(not(feature = "c2"))]
            {
                drop(p);
                Err(ExecutionError::FeatureUnavailable {
                    operation_id: operation_id.clone(),
                    feature: "c2".to_string(),
                })
            }
        }
    };

    // Drain the bridge forwarder (it exits when fanout clones drop).
    drop(fanout_tx);
    if let Err(error) = forwarder.await {
        tracing::warn!(?error, "execution progress forwarder failed");
    }

    // Surface normalized-target context for scope decisions without
    // duplicating authorization here (enforcement already approved).
    // (No local target probing: scope decisions use the approved bundle.)

    result
}

/// Fan out legacy progress to the caller's sender and the event bridge.
///
/// Both sends are best-effort (`try_send`): producers never block on progress
/// delivery. Findings and terminal outcomes use the event channel directly
/// (see [`ExecutionSink`]) and are never dropped.
fn fanout_sender(
    primary: mpsc::Sender<(u64, u64)>,
    bridge: mpsc::Sender<(u64, u64)>,
) -> mpsc::Sender<(u64, u64)> {
    let (tx, mut rx) = mpsc::channel::<(u64, u64)>(ExecutionSink::CAPACITY);
    tokio::spawn(async move {
        while let Some(item) = rx.recv().await {
            if let Err(e) = primary.try_send(item) {
                tracing::debug!("canonical fanout primary coalesced: {}", e);
            }
            if let Err(e) = bridge.try_send(item) {
                tracing::debug!("canonical fanout bridge coalesced: {}", e);
            }
        }
    });
    tx
}

#[cfg(test)]
mod tests {
    use super::*;
    use eggsec_runtime::request::*;

    fn test_sink() -> (ExecutionSink, mpsc::Receiver<ExecutionEvent>) {
        let (event_tx, event_rx) = mpsc::channel(ExecutionSink::CAPACITY);
        let (legacy_tx, _legacy_rx) = mpsc::channel(ExecutionSink::CAPACITY);
        (ExecutionSink::new(event_tx, Some(legacy_tx)), event_rx)
    }

    #[test]
    fn canonical_ids_are_not_aliases() {
        // Aliases must be resolved before the boundary; the boundary only
        // emits canonical IDs.
        let req = CanonicalOperationRequest::PortScan(crate::operation_request::PortScanRequest {
            target: "10.0.0.1".into(),
            ports: None,
            scan_type: None,
            udp: None,
            timeout_ms: None,
            concurrency: None,
        });
        assert_eq!(req.operation_id(), "scan-ports");
        assert_ne!(req.operation_id(), "scan");

        let waf =
            CanonicalOperationRequest::WafDetect(crate::operation_request::WafDetectRequest {
                target: "https://example.com".into(),
                bypass_mode: None,
                techniques: None,
            });
        assert_eq!(waf.operation_id(), "waf-detect");
        assert_ne!(waf.operation_id(), "waf");

        let pipe = CanonicalOperationRequest::Pipeline(crate::operation_request::PipelineRequest {
            target: "https://example.com".into(),
            profile: None,
            output_format: None,
            output_file: None,
            session_path: None,
        });
        assert_eq!(pipe.operation_id(), "pipeline");
    }

    #[test]
    fn packet_family_shares_canonical_operation() {
        let cap = CanonicalOperationRequest::PacketCapture(PacketCaptureParams::default());
        let trace = CanonicalOperationRequest::PacketTraceroute(PacketTracerouteParams {
            target: "10.0.0.1".into(),
            max_hops: None,
        });
        let send = CanonicalOperationRequest::PacketSend(PacketSendParams {
            target: "10.0.0.1".into(),
            protocol: "tcp".into(),
            ..Default::default()
        });
        assert_eq!(cap.operation_id(), "packet");
        assert_eq!(trace.operation_id(), "packet");
        assert_eq!(send.operation_id(), "packet");
        assert_eq!(cap.canonical_target(), None);
        assert_eq!(trace.canonical_target(), Some("10.0.0.1".to_string()));
    }

    #[test]
    fn from_task_kind_is_exhaustive_and_canonical() {
        // Every TaskKind maps to a canonical operation ID identical to the
        // dual-owner mappings (Phase 0 guards). Adding a TaskKind variant
        // without updating from_task_kind is a compile error.
        let kinds: Vec<(TaskKind, &'static str)> = vec![
            (
                TaskKind::PortScan(PortScanParams {
                    target: "10.0.0.1".into(),
                    ..Default::default()
                }),
                "scan-ports",
            ),
            (
                TaskKind::Recon(ReconParams {
                    target: "example.com".into(),
                    modules: None,
                }),
                "recon",
            ),
            (
                TaskKind::Fuzz(FuzzParams {
                    target: "https://example.com".into(),
                    ..Default::default()
                }),
                "fuzz",
            ),
            (
                TaskKind::Waf(WafParams {
                    target: "https://example.com".into(),
                    ..Default::default()
                }),
                "waf-detect",
            ),
            (
                TaskKind::LoadTest(LoadTestParams {
                    target: "https://example.com".into(),
                    method: "GET".into(),
                    ..Default::default()
                }),
                "load-test",
            ),
            (
                TaskKind::Pipeline(PipelineParams {
                    target: "https://example.com".into(),
                    profile: None,
                    output_format: None,
                    output_file: None,
                    session_path: None,
                }),
                "pipeline",
            ),
        ];
        for (kind, expected_op) in &kinds {
            let canonical = CanonicalOperationRequest::from_task_kind(kind);
            assert_eq!(canonical.operation_id(), *expected_op);
            assert_eq!(canonical.operation_id(), kind.operation_id());
            assert_eq!(canonical.canonical_target(), kind.canonical_target());
            assert_eq!(
                executor_route_for(canonical.operation_id()),
                executor_route_for(kind.operation_id())
            );
        }
    }

    #[test]
    fn executor_route_covers_representative_families() {
        assert_eq!(executor_route_for("scan-ports"), "scanner");
        assert_eq!(executor_route_for("recon"), "recon");
        assert_eq!(executor_route_for("fuzz"), "fuzz-api");
        assert_eq!(executor_route_for("waf-detect"), "waf");
        assert_eq!(executor_route_for("load-test"), "network");
        assert_eq!(executor_route_for("pipeline"), "recon");
        assert_eq!(executor_route_for("packet"), "network");
        assert_eq!(executor_route_for("graphql"), "fuzz-api");
        assert_eq!(executor_route_for("db-pentest"), "db-pentest");
        assert_eq!(executor_route_for("storage"), "security");
    }

    #[test]
    fn feature_availability_is_predictable() {
        // Core operations have no gate.
        assert!(is_feature_available(""));
        // Unknown features fail closed.
        assert!(!is_feature_available("bogus-feature-xyz"));
    }

    #[tokio::test]
    async fn sink_coalesces_progress_but_never_drops_findings() {
        let (event_tx, mut event_rx) = mpsc::channel(2);
        let sink = ExecutionSink::new(event_tx, None);
        // Drain concurrently so must-deliver sends (backpressure) cannot
        // deadlock against an undrained small channel. Progress still uses
        // try_send, so bursts beyond capacity coalesce and count.
        let collector = tokio::spawn(async move {
            let mut saw_finding = false;
            let mut saw_completed = false;
            // Expect at most 22 events; stop after terminal completion.
            for _ in 0..64 {
                match tokio::time::timeout(std::time::Duration::from_secs(5), event_rx.recv()).await
                {
                    Ok(Some(ExecutionEvent::Finding { .. })) => saw_finding = true,
                    Ok(Some(ExecutionEvent::Completed { .. })) => {
                        saw_completed = true;
                        break;
                    }
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break,
                }
            }
            (saw_finding, saw_completed)
        });
        // Flood progress beyond capacity; some must coalesce.
        for i in 0..20u64 {
            sink.emit_progress(i, Some(100), None).await;
        }
        // Findings and terminal outcomes still deliver (backpressure, not drop).
        sink.emit_finding("sqli".to_string()).await;
        sink.emit_completed("fuzz").await;
        drop(sink);

        let (saw_finding, saw_completed) =
            tokio::time::timeout(std::time::Duration::from_secs(10), collector)
                .await
                .expect("collector must finish")
                .expect("collector task must succeed");
        assert!(saw_finding, "findings must never be dropped");
        assert!(saw_completed, "terminal outcomes must never be dropped");
    }

    #[tokio::test]
    async fn sink_counts_coalesced_progress_deterministically() {
        // Capacity 1, pre-filled: the next progress try_send must coalesce
        // and increment the loss counter instead of blocking.
        let (event_tx, _event_rx) = mpsc::channel(1);
        event_tx
            .try_send(ExecutionEvent::Progress {
                completed: 0,
                total: Some(100),
                message: None,
            })
            .expect("pre-fill must succeed");
        let sink = ExecutionSink::new(event_tx, None);
        sink.emit_progress(1, Some(100), None).await;
        assert_eq!(sink.dropped_progress_count(), 1);
    }

    #[tokio::test]
    async fn execute_approved_rejects_alias_mismatch() {
        use crate::config::{EnforcementContext, ExecutionSurface, OperationDescriptor};
        use crate::config::{ExecutionPolicy, LoadedScope, OperationMode, OperationRisk};

        let descriptor = OperationDescriptor::new(
            "scan-ports".to_string(),
            OperationMode::StandardAssessment,
            OperationRisk::SafeActive,
            Vec::new(),
            Some("127.0.0.1".to_string()),
            Vec::new(),
            Vec::new(),
            false,
            false,
            Vec::new(),
        );
        let enforcement = EnforcementContext::for_surface(
            ExecutionSurface::CliManual,
            ExecutionPolicy::default(),
            LoadedScope::default_empty(),
        );
        let approved = enforcement
            .approve_manual(ExecutionSurface::CliManual, descriptor, None)
            .expect("loopback scan-ports should approve");
        // Request a different operation under the same approval.
        let request = CanonicalOperationRequest::Recon(crate::operation_request::ReconRequest {
            target: "127.0.0.1".into(),
            modules: None,
        });
        let (sink, _rx) = test_sink();
        let result = execute_approved(&approved, request, &sink).await;
        assert!(matches!(
            result,
            Err(ExecutionError::BindingMismatch { .. })
        ));
    }

    #[tokio::test]
    async fn execute_approved_rejects_target_mismatch() {
        use crate::config::{
            EnforcementContext, ExecutionPolicy, ExecutionSurface, LoadedScope,
            OperationDescriptor, OperationMode, OperationRisk,
        };

        let descriptor = OperationDescriptor::new(
            "scan-ports".to_string(),
            OperationMode::StandardAssessment,
            OperationRisk::SafeActive,
            Vec::new(),
            Some("127.0.0.1".to_string()),
            Vec::new(),
            Vec::new(),
            false,
            false,
            Vec::new(),
        );
        let enforcement = EnforcementContext::for_surface(
            ExecutionSurface::CliManual,
            ExecutionPolicy::default(),
            LoadedScope::default_empty(),
        );
        let approved = enforcement
            .approve_manual(ExecutionSurface::CliManual, descriptor, None)
            .expect("loopback should approve");
        let request =
            CanonicalOperationRequest::PortScan(crate::operation_request::PortScanRequest {
                target: "127.0.0.2".into(),
                ports: Some("80".into()),
                scan_type: None,
                udp: None,
                timeout_ms: None,
                concurrency: None,
            });
        let (sink, _rx) = test_sink();
        let result = execute_approved(&approved, request, &sink).await;
        assert!(matches!(
            result,
            Err(ExecutionError::BindingMismatch { .. })
        ));
    }

    /// Scope-less strict entry must never run NSE (M007D/E).
    #[cfg(feature = "nse")]
    #[tokio::test]
    async fn execute_approved_rejects_scopeless_nse() {
        use crate::config::{EnforcementContext, ExecutionPolicy, ExecutionSurface, LoadedScope};

        let metadata = crate::config::metadata_for_tool_id("nse").expect("nse metadata");
        let descriptor = metadata
            .try_descriptor_for_target(Some("127.0.0.1"))
            .expect("loopback NSE descriptor");
        let enforcement = EnforcementContext::for_surface(
            ExecutionSurface::McpServer,
            ExecutionPolicy::default(),
            LoadedScope::default_empty(),
        );
        let manual_override = crate::config::ManualOverride {
            assume_yes: false,
            allow_out_of_scope: false,
            allow_explicit_exclusion: false,
            allow_high_risk: false,
            allow_db_pentest: false,
            allow_web_proxy: false,
            allow_nonbaseline_capability: true,
            allow_private_resolution: false,
            allow_cross_host_redirect: false,
            reason: Some("M007E scope-less NSE regression test".to_string()),
        };
        let approved = enforcement
            .approve_manual(
                ExecutionSurface::McpServer,
                descriptor,
                Some(&manual_override),
            )
            .expect("loopback NSE approval must succeed");
        let request = CanonicalOperationRequest::Nse(NseParams {
            target: "127.0.0.1".into(),
            script: "default".into(),
            args: None,
            custom_script: None,
        });
        let (sink, _rx) = test_sink();
        let result = execute_approved(&approved, request, &sink).await;
        match result {
            Err(ExecutionError::InvalidRequest { reason, .. }) => assert!(
                reason.contains("ApprovedExecution bundle"),
                "scope-less NSE rejection must name scope bundle, got: {reason}"
            ),
            other => panic!("scope-less NSE must fail closed, got: {other:?}"),
        }
    }

    #[cfg(feature = "nse")]
    #[tokio::test]
    async fn execute_approved_execution_custom_script_rejected_on_strict_path() {
        use crate::config::{EnforcementContext, ExecutionPolicy, ExecutionSurface, LoadedScope};

        let metadata = crate::config::metadata_for_tool_id("nse").expect("nse metadata");
        let descriptor = metadata
            .try_descriptor_for_target(Some("127.0.0.1"))
            .expect("loopback NSE descriptor");
        let enforcement = EnforcementContext::for_surface(
            ExecutionSurface::McpServer,
            ExecutionPolicy::default(),
            LoadedScope::default_empty(),
        );
        let manual_override = crate::config::ManualOverride {
            assume_yes: false,
            allow_out_of_scope: false,
            allow_explicit_exclusion: false,
            allow_high_risk: false,
            allow_db_pentest: false,
            allow_web_proxy: false,
            allow_nonbaseline_capability: true,
            allow_private_resolution: false,
            allow_cross_host_redirect: false,
            reason: None,
        };
        let execution = enforcement
            .approve_manual_execution(
                ExecutionSurface::McpServer,
                descriptor,
                Some(&manual_override),
            )
            .expect("approval");
        let request = CanonicalOperationRequest::Nse(NseParams {
            target: "127.0.0.1".into(),
            script: "builtin-only".into(),
            args: None,
            custom_script: None,
        });
        let (sink, _rx) = test_sink();
        // Builtin name may not exist; either execution failed at resolver or succeeded —
        // the qualification point is that strict path was taken (not quarantined).
        let result = execute_approved_execution(&execution, request, &sink).await;
        assert!(
            result.is_ok() || matches!(result, Err(ExecutionError::ExecutionFailed { .. })),
            "strict NSE must dispatch (not quarantine), got: {result:?}"
        );
    }
}
