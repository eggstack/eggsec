use eggsec_runtime::dispatcher::TaskDispatcher;
use eggsec_runtime::event::TaskOutcome;
use eggsec_runtime::request::RunRequest;
use eggsec_runtime::RuntimeError;

use crate::app::task_runtime::TuiDispatcherContext;
use arc_swap::ArcSwap;
use std::sync::Arc;

/// TUI-side task dispatcher: shallow adapter onto the canonical engine boundary.
///
/// Converts `TaskKind` → canonical operation request and delegates to the
/// single engine executor owner (`dispatch::execute_canonical`). It owns no
/// independent operation→executor mapping beyond this explicit conversion;
/// packet multiplexers select their canonical request before execution, and
/// unsupported tasks fail explicitly.
///
/// Result/envelope conversion is engine-owned
/// (`eggsec::dispatch::task_result_envelope`); this adapter consumes it
/// rather than maintaining a parallel `TaskResult` match (Phase 3 closure).
///
/// Enforcement for TUI manual actions happens at the action layer via
/// `EnforcementFacade` (exact descriptor binding, Phase 0); this dispatcher
/// owns lifecycle conversion (progress/outcome) and rendering delivery, not
/// policy semantics. Daemon-backed execution reaches the same executor owner
/// via `runtime_bridge` bundle → `execute_approved`.
pub(crate) struct TuiTaskDispatcher {
    executor_context: Arc<ArcSwap<TuiDispatcherContext>>,
}

impl TuiTaskDispatcher {
    pub fn new(executor_context: Arc<ArcSwap<TuiDispatcherContext>>) -> Self {
        Self { executor_context }
    }
}

impl TaskDispatcher for TuiTaskDispatcher {
    fn dispatch(
        &self,
        request: RunRequest,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<TaskOutcome, RuntimeError>> + Send>,
    > {
        let ctx = self.executor_context.load();
        let progress_tx = ctx.progress_tx.clone();
        let result_tx = ctx.result_tx.clone();
        let scope = ctx.scope.clone();

        Box::pin(async move {
            // Shallow conversion: TaskKind → canonical request (exhaustive),
            // then single-owner execution. No second dispatch table here.
            let canonical =
                eggsec::dispatch::CanonicalOperationRequest::from_task_kind(&request.task_kind);
            let sink = eggsec::dispatch::ExecutionSink::detached(progress_tx);
            // Scope-sensitive tasks (load-test) require the manual enforcement
            // scope snapshot; other families ignore it. Missing scope fails
            // closed (no wildcard).
            let task_result = match scope {
                Some(scope) => {
                    eggsec::dispatch::execute_canonical_with_scope(canonical, scope, &sink).await
                }
                None => eggsec::dispatch::execute_canonical(canonical, &sink).await,
            }
            .map_err(|e| match e {
                eggsec::dispatch::ExecutionError::FeatureUnavailable {
                    operation_id,
                    feature,
                } => RuntimeError::DispatchFailed(format!(
                    "unsupported task kind (feature '{feature}' not compiled for '{operation_id}')"
                )),
                other => RuntimeError::DispatchFailed(format!("task execution failed: {other}")),
            })?;

            // Convert to envelope via the single engine-owned mapping
            // (no parallel TaskResult match here), since TaskResult is not Clone.
            let envelope = eggsec::dispatch::task_result_envelope(&task_result);

            // Send typed result through the channel for TUI rendering.
            if let Err(error) = result_tx.send(task_result).await {
                tracing::warn!(%error, "TUI result receiver dropped before task completion");
            }

            // Return a structured envelope so non-TUI frontends
            // (daemon, REST, MCP) also receive useful completion data.
            Ok(TaskOutcome::Result(envelope))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eggsec::dispatch::TaskResult;
    use eggsec_runtime::event::TaskOutcome;

    #[tokio::test]
    async fn task_dispatcher_creation() {
        let (progress_tx, _) = tokio::sync::mpsc::channel(100);
        let (result_tx, _) = tokio::sync::mpsc::channel(1);
        let ctx = Arc::new(ArcSwap::from_pointee(TuiDispatcherContext {
            progress_tx,
            result_tx,
            scope: None,
        }));
        let dispatcher = TuiTaskDispatcher::new(Arc::clone(&ctx));
        assert!(
            Arc::ptr_eq(&dispatcher.executor_context, &ctx),
            "dispatcher must retain the supplied executor context"
        );
        assert!(
            dispatcher.executor_context.load().scope.is_none(),
            "dispatcher context scope must match the supplied context"
        );
    }

    #[test]
    fn envelope_error_has_kind_and_message() {
        let result = TaskResult::Error("connection refused".into());
        let envelope = eggsec::dispatch::task_result_envelope(&result);
        assert_eq!(envelope.kind, "error");
        assert_eq!(envelope.summary.as_deref(), Some("connection refused"));
    }

    #[test]
    fn envelope_task_outcome_is_result_variant() {
        let result = TaskResult::Error("test".into());
        let envelope = eggsec::dispatch::task_result_envelope(&result);
        let outcome = TaskOutcome::Result(envelope);
        assert!(matches!(outcome, TaskOutcome::Result(_)));
        if let TaskOutcome::Result(env) = outcome {
            assert_eq!(env.kind, "error");
            assert!(env.summary.is_some());
        }
    }

    #[test]
    fn envelope_packet_capture_has_count() {
        let result = TaskResult::PacketCapture {
            packets_captured: 42,
            output_file: Some("/tmp/capture.pcap".into()),
            #[cfg(any(feature = "packet-inspection", feature = "stress-testing"))]
            packets: vec![],
        };
        let envelope = eggsec::dispatch::task_result_envelope(&result);
        assert_eq!(envelope.kind, "packet-capture");
        assert!(envelope.summary.is_some());
        assert!(envelope.summary.unwrap().contains("42"));
    }

    #[test]
    fn envelope_packet_traceroute_has_hop_count() {
        let result = TaskResult::PacketTraceroute { hops: vec![] };
        let envelope = eggsec::dispatch::task_result_envelope(&result);
        assert_eq!(envelope.kind, "traceroute");
        assert!(envelope.summary.is_some());
        assert!(envelope.summary.unwrap().contains("0 hops"));
    }

    #[test]
    fn envelope_packet_send_has_counts() {
        let result = TaskResult::PacketSend {
            packets_sent: 10,
            bytes_sent: 640,
        };
        let envelope = eggsec::dispatch::task_result_envelope(&result);
        assert_eq!(envelope.kind, "packet-send");
        assert!(envelope.summary.is_some());
        let summary = envelope.summary.unwrap();
        assert!(summary.contains("10 packets"));
        assert!(summary.contains("640 bytes"));
    }

    #[test]
    fn envelope_waf_stress_has_count() {
        let result = TaskResult::WafStress(vec![]);
        let envelope = eggsec::dispatch::task_result_envelope(&result);
        assert_eq!(envelope.kind, "waf-stress");
        assert!(envelope.summary.is_some());
        assert!(envelope.summary.unwrap().contains("0 bypasses"));
    }

    #[test]
    fn envelope_artifacts_are_empty_by_default() {
        let result = TaskResult::Error("test".into());
        let envelope = eggsec::dispatch::task_result_envelope(&result);
        assert!(envelope.artifacts.is_empty());
    }

    #[test]
    fn envelope_payload_is_empty_json() {
        let result = TaskResult::Error("test".into());
        let envelope = eggsec::dispatch::task_result_envelope(&result);
        assert_eq!(envelope.payload, serde_json::json!({}));
    }

    #[test]
    fn envelope_port_scan_has_port_count() {
        let result = TaskResult::PortScan(eggsec::scanner::PortScanResults {
            host: "10.0.0.1".into(),
            ports_scanned: 1000,
            open_ports: vec![],
            total_open_ports: 0,
            results_truncated: false,
            duration_ms: 500,
            spoof_stats: None,
            #[cfg(feature = "udp-scan")]
            udp_host_state: None,
            #[cfg(feature = "udp-scan")]
            udp_evidence: None,
        });
        let envelope = eggsec::dispatch::task_result_envelope(&result);
        assert_eq!(envelope.kind, "port-scan");
        assert!(envelope.summary.unwrap().contains("1000"));
    }

    #[test]
    fn envelope_recon_has_target() {
        let result = TaskResult::Recon(eggsec::recon::FullReconResult {
            target: "example.com".into(),
            ..Default::default()
        });
        let envelope = eggsec::dispatch::task_result_envelope(&result);
        assert_eq!(envelope.kind, "recon");
        assert!(envelope.summary.unwrap().contains("example.com"));
    }

    #[test]
    fn envelope_load_test_has_request_count() {
        use rustc_hash::FxHashMap;
        let result = TaskResult::LoadTest(eggsec::loadtest::metrics::LoadTestResults {
            target_url: "http://target.local".into(),
            total_requests: 500,
            successful_requests: 490,
            failed_requests: 10,
            total_duration_ms: 10000,
            requests_per_second: 50.0,
            latency_min_ms: 1.0,
            latency_max_ms: 200.0,
            latency_mean_ms: 10.0,
            latency_p50_ms: 5.0,
            latency_p90_ms: 30.0,
            latency_p95_ms: 50.0,
            latency_p99_ms: 150.0,
            status_codes: FxHashMap::default(),
            errors: vec![],
            error_kinds: FxHashMap::default(),
        });
        let envelope = eggsec::dispatch::task_result_envelope(&result);
        assert_eq!(envelope.kind, "load-test");
        assert!(envelope.summary.unwrap().contains("500"));
        let percentiles = envelope
            .payload
            .get("latency_percentiles")
            .and_then(|v| v.as_array());
        assert!(percentiles.is_some());
        assert_eq!(percentiles.unwrap().len(), 6);
    }

    #[test]
    fn envelope_graphql_has_finding_count() {
        let result = TaskResult::GraphQl(eggsec::dispatch::GraphQlResults {
            target: "http://gql.local".into(),
            introspection_enabled: true,
            depth_limit_bypassed: false,
            alias_overload_vulnerable: false,
            injection_findings: vec!["sql-injection".into()],
            total_requests: 20,
            errors: 0,
            duration_ms: 1000,
        });
        let envelope = eggsec::dispatch::task_result_envelope(&result);
        assert_eq!(envelope.kind, "graphql");
        assert!(envelope.summary.unwrap().contains("1"));
    }

    #[test]
    fn envelope_fingerprint_has_service_count() {
        let result = TaskResult::Fingerprint(eggsec::scanner::FingerprintResults {
            host: "10.0.0.1".into(),
            ports_scanned: 100,
            services_identified: 5,
            total_services_identified: 5,
            duration_ms: 300,
            results: vec![],
        });
        let envelope = eggsec::dispatch::task_result_envelope(&result);
        assert_eq!(envelope.kind, "fingerprint");
        assert!(envelope.summary.unwrap().contains("5"));
    }

    #[test]
    fn envelope_endpoint_scan_has_endpoint_count() {
        let result = TaskResult::EndpointScan(eggsec::scanner::EndpointScanResults {
            base_url: "http://api.local".into(),
            endpoints_scanned: 50,
            endpoints_found: 12,
            total_endpoints_matched: 12,
            interesting_findings: 3,
            duration_ms: 2000,
            results: vec![],
        });
        let envelope = eggsec::dispatch::task_result_envelope(&result);
        assert_eq!(envelope.kind, "endpoint-scan");
        assert!(envelope.summary.unwrap().contains("12"));
    }

    #[test]
    fn envelope_waf_detection_has_name() {
        let result = TaskResult::WafDetection(eggsec::waf::WafDetectionResult {
            waf_name: Some("Cloudflare".into()),
            confidence: 95,
            request_error: None,
            matched_headers: vec![],
            matched_cookies: vec![],
            matched_patterns: vec![],
            server_header: None,
            status_code: 403,
        });
        let envelope = eggsec::dispatch::task_result_envelope(&result);
        assert_eq!(envelope.kind, "waf");
        assert!(envelope.summary.unwrap().contains("Cloudflare"));
    }

    #[test]
    fn envelope_waf_detection_no_match() {
        let result = TaskResult::WafDetection(eggsec::waf::WafDetectionResult {
            waf_name: None,
            confidence: 0,
            request_error: None,
            matched_headers: vec![],
            matched_cookies: vec![],
            matched_patterns: vec![],
            server_header: None,
            status_code: 200,
        });
        let envelope = eggsec::dispatch::task_result_envelope(&result);
        assert_eq!(envelope.kind, "waf");
        assert_eq!(envelope.summary.as_deref(), Some("No WAF detected"));
        assert_eq!(envelope.payload["waf_name"], serde_json::Value::Null);
        assert_eq!(envelope.payload["confidence"], 0);
        assert_eq!(envelope.payload["request_error"], serde_json::Value::Null);
    }

    #[test]
    fn envelope_auth_has_finding_count() {
        let result = TaskResult::Auth(eggsec::auth::AuthTestReport {
            target: "http://auth.local".into(),
            tests_run: vec![],
            brute_force: None,
            credential_stuffing: None,
            lockout_detection: None,
            rate_limit: None,
            mfa: None,
            session: None,
            timing: None,
            password_policy: None,
            total_attempts: 0,
            findings: vec![],
        });
        let envelope = eggsec::dispatch::task_result_envelope(&result);
        assert_eq!(envelope.kind, "auth-test");
        assert!(envelope.summary.unwrap().contains("0"));
    }

    #[test]
    fn envelope_oauth_has_vulnerability_counts() {
        let result = TaskResult::OAuth(eggsec::dispatch::OAuthResults {
            target: "http://oauth.local".into(),
            redirect_vulnerabilities: vec!["open-redirect".into()],
            scope_vulnerabilities: vec![],
            state_vulnerabilities: vec!["missing-state".into(), "weak-state".into()],
            grant_vulnerabilities: vec![],
            total_requests: 30,
            errors: 0,
            duration_ms: 1500,
        });
        let envelope = eggsec::dispatch::task_result_envelope(&result);
        assert_eq!(envelope.kind, "oauth");
        let summary = envelope.summary.unwrap();
        assert!(summary.contains("redirect: 1"));
        assert!(summary.contains("scope: 0"));
        assert!(summary.contains("state: 2"));
    }

    #[test]
    fn envelope_waf_bypass_has_bypass_count() {
        let detection = eggsec::waf::WafDetectionResult {
            waf_name: Some("ModSecurity".into()),
            confidence: 90,
            request_error: None,
            matched_headers: vec![],
            matched_cookies: vec![],
            matched_patterns: vec![],
            server_header: None,
            status_code: 403,
        };
        let result = TaskResult::WafBypass {
            detection,
            bypasses: vec![],
        };
        let envelope = eggsec::dispatch::task_result_envelope(&result);
        assert_eq!(envelope.kind, "waf-bypass");
        assert!(envelope.summary.unwrap().contains("0 bypasses"));
    }

    #[test]
    fn envelope_pipeline_has_stage_count() {
        let result = TaskResult::Pipeline(eggsec::pipeline::PipelineReport {
            target: "10.0.0.1".into(),
            stage_results: vec![],
            total_duration_ms: 5000,
            open_ports: vec![],
            services: vec![],
            endpoints: vec![],
            checkpoint_error: None,
            manifest: None,
            vuln_assessment: None,
            load_test_results: None,
            #[cfg(feature = "web-proxy")]
            web_proxy_report: None,
        });
        let envelope = eggsec::dispatch::task_result_envelope(&result);
        assert_eq!(envelope.kind, "pipeline");
        assert!(envelope.summary.unwrap().contains("0 stages"));
    }
}
