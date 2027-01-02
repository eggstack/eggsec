//! MCP/REST-facing tools for passive LAN/WLAN/BLE inventory (defensive operations only).

use async_trait::async_trait;
use chrono::Utc;
use serde::de::DeserializeOwned;

use crate::dispatch::canonical_execution::{
    execute_canonical_with_scope, task_result_envelope, CanonicalOperationRequest, ExecutionSink,
};
use crate::dispatch::TaskResult;
use crate::error::EggsecError;
use crate::tool::traits::{
    AttackSurface, CapabilityExample, SecurityTool, ToolCapability, ToolCategory,
    ToolExecutionContext,
};
use crate::tool::{ToolRequest, ToolResponse, ToolResult};
use eggsec_runtime::request::{
    BleScanParams, DhcpRogueCheckParams, DnsTrustCheckParams, LanDiscoverParams,
    LanExposedServicesParams, LanScanParams, PacketCaptureParams, WirelessInventoryParams,
    WirelessParams,
};

#[derive(Clone)]
pub struct LocalNetworkDispatchTool {
    tool_id: &'static str,
    display_name: &'static str,
    description: &'static str,
}

impl LocalNetworkDispatchTool {
    pub fn wireless() -> Self {
        Self {
            tool_id: "wireless",
            display_name: "Wireless Scanning",
            description: "Passive Wi-Fi network discovery on a scoped interface.",
        }
    }

    pub fn wireless_inventory() -> Self {
        Self {
            tool_id: "wireless-inventory",
            display_name: "Wireless Adapter Inventory",
            description: "List local Wi-Fi/BLE adapters and capabilities (no RF scan).",
        }
    }

    pub fn ble_scan() -> Self {
        Self {
            tool_id: "ble-scan",
            display_name: "BLE Device Discovery",
            description: "Passive Bluetooth Low Energy device discovery.",
        }
    }

    pub fn lan_discover() -> Self {
        Self {
            tool_id: "lan-discover",
            display_name: "LAN Device Discovery",
            description: "Discover neighbors on the local LAN (ARP/neighbor table, optional mDNS/SSDP enrichment).",
        }
    }

    pub fn lan_scan() -> Self {
        Self {
            tool_id: "lan-scan",
            display_name: "LAN Network Scan",
            description: "Active discovery and port inventory on a scoped local /24.",
        }
    }

    pub fn dhcp_rogue_check() -> Self {
        Self {
            tool_id: "dhcp-rogue-check",
            display_name: "Rogue DHCP Check",
            description: "Detect unexpected DHCP offers on the local segment.",
        }
    }

    pub fn dns_trust_check() -> Self {
        Self {
            tool_id: "dns-trust-check",
            display_name: "DNS Trust Check",
            description: "Compare system DNS resolvers against trusted baselines.",
        }
    }

    pub fn lan_exposed_services() -> Self {
        Self {
            tool_id: "lan-exposed-services",
            display_name: "LAN Exposed Services",
            description: "Find risky exposed services on hosts in a scoped local subnet.",
        }
    }
}

#[cfg(feature = "packet-inspection")]
#[derive(Clone)]
pub struct PacketCaptureTool {
    tool_id: &'static str,
}

#[cfg(feature = "packet-inspection")]
impl PacketCaptureTool {
    pub fn canonical() -> Self {
        Self { tool_id: "packet" }
    }

    pub fn capture_alias() -> Self {
        Self {
            tool_id: "packet-capture",
        }
    }
}

fn parse_params<T: DeserializeOwned>(params: &serde_json::Value) -> ToolResult<T> {
    serde_json::from_value(params.clone())
        .map_err(|e| EggsecError::Validation(format!("invalid params: {e}")))
}

fn task_to_response(request: &ToolRequest, tool_id: &str, result: TaskResult) -> ToolResponse {
    let started_at = Utc::now();
    let failed = matches!(result, TaskResult::Error(_));
    let error_msg = if let TaskResult::Error(ref msg) = result {
        Some(msg.clone())
    } else {
        None
    };
    let envelope = task_result_envelope(&result);
    ToolResponse {
        request_id: request.id.clone(),
        tool_id: tool_id.to_string(),
        status: if failed {
            crate::tool::ResponseStatus::Failed
        } else {
            crate::tool::ResponseStatus::Success
        },
        results: serde_json::json!({
            "kind": envelope.kind,
            "summary": envelope.summary,
            "payload": envelope.payload,
        }),
        metadata: crate::tool::ResponseMetadata {
            started_at,
            completed_at: Utc::now(),
            duration_ms: 0,
            targets_scanned: 1,
            findings_count: 0,
        },
        errors: error_msg
            .map(|m| vec![crate::tool::ToolError::new("EXECUTION_FAILED", m)])
            .unwrap_or_default(),
        findings: vec![],
    }
}

async fn run_canonical_op(
    request: CanonicalOperationRequest,
    scope: crate::config::Scope,
) -> Result<TaskResult, EggsecError> {
    let (legacy_tx, _legacy_rx) = tokio::sync::mpsc::channel(16);
    let sink = ExecutionSink::detached(legacy_tx);
    execute_canonical_with_scope(request, scope, &sink)
        .await
        .map_err(|e| EggsecError::Runtime(e.to_string()))
}

#[async_trait]
impl SecurityTool for LocalNetworkDispatchTool {
    fn id(&self) -> &'static str {
        self.tool_id
    }

    fn name(&self) -> &'static str {
        self.display_name
    }

    fn category(&self) -> ToolCategory {
        ToolCategory::Recon
    }

    fn description(&self) -> &'static str {
        self.description
    }

    async fn execute(&self, _request: ToolRequest) -> ToolResult<ToolResponse> {
        Err(EggsecError::Validation(
            "local-network tools require execution context with scope: use \
             EnforcedDispatcher::dispatch_execution() with an ApprovedExecution bundle"
                .to_string(),
        ))
    }

    async fn execute_with_context(
        &self,
        request: ToolRequest,
        context: &ToolExecutionContext,
    ) -> ToolResult<ToolResponse> {
        let scope = context.scope.clone();
        let tool_id = self.tool_id;
        let canonical = match tool_id {
            "wireless-inventory" => {
                let params: WirelessInventoryParams = parse_params(&request.params)?;
                CanonicalOperationRequest::WirelessInventory(params)
            }
            "lan-discover" => {
                let params: LanDiscoverParams = parse_params(&request.params)?;
                CanonicalOperationRequest::LanDiscover(params)
            }
            "dhcp-rogue-check" => {
                let params: DhcpRogueCheckParams = parse_params(&request.params)?;
                CanonicalOperationRequest::DhcpRogueCheck(params)
            }
            "dns-trust-check" => {
                let params: DnsTrustCheckParams = parse_params(&request.params)?;
                CanonicalOperationRequest::DnsTrustCheck(params)
            }
            "lan-scan" => {
                let mut params: LanScanParams = parse_params(&request.params)?;
                if params.subnet.is_none() && !request.target.value.is_empty() {
                    params.subnet = Some(request.target.value.clone());
                }
                CanonicalOperationRequest::LanScan(params)
            }
            "lan-exposed-services" => {
                let mut params: LanExposedServicesParams = parse_params(&request.params)?;
                if params.subnet.is_none() && !request.target.value.is_empty() {
                    params.subnet = Some(request.target.value.clone());
                }
                CanonicalOperationRequest::LanExposedServices(params)
            }
            "ble-scan" => {
                let params: BleScanParams = parse_params(&request.params)?;
                CanonicalOperationRequest::BleScan(params)
            }
            "wireless" => {
                let mut params: WirelessParams = parse_params(&request.params)?;
                if params.interface.is_none() && !request.target.value.is_empty() {
                    params.interface = Some(request.target.value.clone());
                }
                if params.interface.is_none() {
                    return Err(EggsecError::Validation(
                        "wireless scan requires interface (target or params.interface)".to_string(),
                    ));
                }
                CanonicalOperationRequest::Wireless(params)
            }
            other => {
                return Err(EggsecError::Validation(format!(
                    "unsupported local-network tool id: {other}"
                )));
            }
        };
        let result = run_canonical_op(canonical, scope).await?;

        Ok(task_to_response(&request, tool_id, result))
    }

    fn capabilities(&self) -> Vec<ToolCapability> {
        vec![ToolCapability {
            name: self.tool_id.to_string(),
            description: self.description.to_string(),
            parameters: vec![],
            examples: vec![CapabilityExample {
                description: format!("Run {}", self.display_name),
                params: serde_json::json!({}),
            }],
            attack_surface: vec![AttackSurface::Network],
            severity_potential: vec![],
            prerequisites: vec![],
            estimated_duration_ms: 30_000,
        }]
    }
}

#[cfg(feature = "packet-inspection")]
#[async_trait]
impl SecurityTool for PacketCaptureTool {
    fn id(&self) -> &'static str {
        self.tool_id
    }

    fn name(&self) -> &'static str {
        "Packet Capture"
    }

    fn category(&self) -> ToolCategory {
        ToolCategory::Recon
    }

    fn description(&self) -> &'static str {
        "Capture live packets on a scoped interface (read-only inventory; requires privileges on live paths)."
    }

    async fn execute(&self, _request: ToolRequest) -> ToolResult<ToolResponse> {
        Err(EggsecError::Validation(
            "packet-capture requires execution context with scope: use \
             EnforcedDispatcher::dispatch_execution() with an ApprovedExecution bundle"
                .to_string(),
        ))
    }

    async fn execute_with_context(
        &self,
        request: ToolRequest,
        _context: &ToolExecutionContext,
    ) -> ToolResult<ToolResponse> {
        let mut params: PacketCaptureParams = parse_params(&request.params)?;
        if params.interface.is_none() && !request.target.value.is_empty() {
            params.interface = Some(request.target.value.clone());
        }
        let interface = params.interface.unwrap_or_else(|| "eth0".to_string());
        let filter = params.filter.unwrap_or_default();
        let max_packets = params.max_packets.unwrap_or(100);
        let promiscuous = params.promiscuous.unwrap_or(true);

        let capture = PacketCaptureParams {
            interface: Some(interface),
            filter: Some(filter),
            max_packets: Some(max_packets),
            promiscuous: Some(promiscuous),
            ..Default::default()
        };
        let result = run_canonical_op(
            CanonicalOperationRequest::PacketCapture(capture),
            _context.scope.clone(),
        )
        .await?;

        Ok(task_to_response(&request, self.tool_id, result))
    }

    fn capabilities(&self) -> Vec<ToolCapability> {
        vec![ToolCapability {
            name: self.tool_id.to_string(),
            description: "Live packet capture on a scoped interface".to_string(),
            parameters: vec![],
            examples: vec![],
            attack_surface: vec![AttackSurface::Network],
            severity_potential: vec![],
            prerequisites: vec![],
            estimated_duration_ms: 60_000,
        }]
    }
}
