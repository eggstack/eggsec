use async_trait::async_trait;
use chrono::Utc;

use crate::error::EggsecError;
use crate::tool::traits::{
    AttackSurface, CapabilityExample, ParameterDef, ParameterType, SecurityTool, ToolCapability,
    ToolCategory, ToolExecutionContext,
};
use crate::tool::{ToolRequest, ToolResponse, ToolResult};

#[derive(Clone)]
pub struct LoadTestTool;

impl LoadTestTool {
    pub fn new() -> Self {
        Self
    }
}

impl Default for LoadTestTool {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SecurityTool for LoadTestTool {
    fn id(&self) -> &'static str {
        "load"
    }

    fn name(&self) -> &'static str {
        "Load Tester"
    }

    fn category(&self) -> ToolCategory {
        ToolCategory::LoadTest
    }

    fn description(&self) -> &'static str {
        "Run HTTP load tests to measure server performance and gather metrics under concurrent load."
    }

    async fn execute(&self, _request: ToolRequest) -> ToolResult<ToolResponse> {
        // Fail closed: raw execution without an enforcement-scope snapshot
        // cannot construct a transport authority. Strict surfaces must use
        // `execute_with_context()` via `EnforcedDispatcher::dispatch_execution()`
        // with an `ApprovedExecution` bundle.
        Err(EggsecError::Validation(
            "load-test tool requires execution context with scope: use \
             EnforcedDispatcher::dispatch_execution() with an ApprovedExecution bundle \
             (no wildcard default)"
                .to_string(),
        ))
    }

    async fn execute_with_context(
        &self,
        request: ToolRequest,
        context: &ToolExecutionContext,
    ) -> ToolResult<ToolResponse> {
        let started_at = Utc::now();
        let target = &request.target.value;

        let params = &request.params;

        let requests = params
            .get("requests")
            .and_then(|v| v.as_u64())
            .unwrap_or(100);

        let concurrency = params
            .get("concurrency")
            .and_then(|v| v.as_u64())
            .unwrap_or(10) as usize;

        // Method/body/headers go through the same canonical normalizers as
        // every other surface, so a wire client cannot bypass the header
        // deny-rules by driving this tool directly.
        let method = eggsec_tool_core::operation_request::normalize_http_method(
            params.get("method").and_then(|v| v.as_str()),
        )
        .map_err(|e| EggsecError::Validation(e.to_string()))?;
        let body = eggsec_tool_core::operation_request::normalize_load_test_body(
            &method,
            params.get("body").and_then(|v| v.as_str()),
        )
        .map_err(|e| EggsecError::Validation(e.to_string()))?;
        let raw_headers: Vec<String> = params
            .get("headers")
            .and_then(|v| v.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let headers =
            eggsec_tool_core::operation_request::normalize_load_test_headers(&raw_headers)
                .map_err(|e| EggsecError::Validation(e.to_string()))?;

        let run_cfg = crate::loadtest::LoadTestRunConfig {
            url: target.clone(),
            requests,
            concurrency,
            timeout: std::time::Duration::from_secs(30),
            method,
            body,
            headers,
            common: crate::types::CommonHttpArgs::default(),
            tui_mode: false,
        };

        let config = crate::config::load_config(None::<&str>)
            .inspect_err(|e| {
                tracing::warn!(error = %e, "Failed to load config for loadtest, using defaults");
            })
            .unwrap_or_default();

        let mut runner =
            crate::loadtest::runner::LoadTestRunner::from_config_with_engine(run_cfg, &config)?;
        // The scope snapshot comes from the same EnforcementContext that
        // approved the operation — never a reloaded config or wildcard.
        runner.set_scope(context.scope.clone());
        runner.set_transport_enforce_gates(context.transport_enforce_gates);
        let results = tokio::time::timeout(std::time::Duration::from_secs(60), runner.run())
            .await
            .map_err(|e| crate::error::EggsecError::Timeout {
                timeout_ms: 60_000,
                operation: format!("Load test timed out after 60s: {}", e),
            })?
            .map_err(|e| crate::error::EggsecError::Runtime(format!("Load test failed: {}", e)))?;

        let completed_at = Utc::now();
        let duration_ms = (completed_at - started_at).num_milliseconds().max(0) as u64;

        let results_json = serde_json::to_value(&results)
            .unwrap_or_else(|e| {
                tracing::warn!(error = %e, "Failed to serialize load test results");
                serde_json::json!({ "target": target, "requests": requests, "concurrency": concurrency })
            });

        Ok(ToolResponse {
            request_id: request.id,
            tool_id: "load".to_string(),
            status: crate::tool::ResponseStatus::Success,
            results: results_json,
            metadata: crate::tool::ResponseMetadata {
                started_at,
                completed_at,
                duration_ms,
                targets_scanned: 1,
                findings_count: 0,
            },
            errors: vec![],
            findings: vec![],
        })
    }

    fn capabilities(&self) -> Vec<ToolCapability> {
        vec![
            ToolCapability {
                name: "load-test".to_string(),
                description: "Load testing capability required by policy".to_string(),
                parameters: vec![],
                examples: vec![],
                attack_surface: vec![AttackSurface::Web],
                severity_potential: vec![],
                prerequisites: vec![],
                estimated_duration_ms: 0,
            },
            ToolCapability {
                name: "http_load_test".to_string(),
                description: "Run HTTP load test".to_string(),
                parameters: vec![
                    ParameterDef {
                        name: "target".to_string(),
                        param_type: ParameterType::Url,
                        required: true,
                        default: None,
                        description: "Target URL".to_string(),
                    },
                    ParameterDef {
                        name: "requests".to_string(),
                        param_type: ParameterType::Integer,
                        required: false,
                        default: Some(serde_json::json!(100)),
                        description: "Total number of requests".to_string(),
                    },
                    ParameterDef {
                        name: "concurrency".to_string(),
                        param_type: ParameterType::Integer,
                        required: false,
                        default: Some(serde_json::json!(10)),
                        description: "Number of concurrent connections".to_string(),
                    },
                    ParameterDef {
                        name: "method".to_string(),
                        param_type: ParameterType::String,
                        required: false,
                        default: Some(serde_json::json!("GET")),
                        description: "HTTP method (GET, POST, PUT, PATCH, DELETE)".to_string(),
                    },
                    ParameterDef {
                        name: "body".to_string(),
                        param_type: ParameterType::String,
                        required: false,
                        default: None,
                        description: "Request body. Rejected for bodyless methods (GET, HEAD)"
                            .to_string(),
                    },
                    ParameterDef {
                        name: "headers".to_string(),
                        param_type: ParameterType::String,
                        required: false,
                        default: None,
                        description: "Request headers as an array of \"Name: Value\" entries. \
                                      Host, Content-Length and hop-by-hop headers are not settable"
                            .to_string(),
                    },
                ],
                examples: vec![CapabilityExample {
                    description: "Load test with 1000 requests".to_string(),
                    params: serde_json::json!({
                        "target": "https://example.com/api",
                        "requests": 1000,
                        "concurrency": 20
                    }),
                }],
                attack_surface: vec![AttackSurface::Web, AttackSurface::Api],
                severity_potential: vec![],
                prerequisites: vec![],
                estimated_duration_ms: 60_000,
            },
        ]
    }

    fn validate(&self, request: &ToolRequest) -> ToolResult<()> {
        if request.target.value.is_empty() {
            return Err(EggsecError::Validation("Target is required".to_string()));
        }
        Ok(())
    }
}
