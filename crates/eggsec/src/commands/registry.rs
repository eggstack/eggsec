//! Command registry — static, inspectable command metadata for CLI/TUI dispatch.
//!
//! The registry maps command IDs to metadata and descriptor builders, enabling
//! incremental migration from the legacy `handle_command()` match dispatch.
//!
//! The registry is **metadata and routing, not authorization**. All side-effecting
//! operations still flow through `EnforcementContext::evaluate()` before execution.

use crate::config::{metadata_for_tool_id, OperationDescriptor, OperationMetadata};

/// Command category for classification and diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandCategory {
    /// Network operations requiring enforcement (scans, fuzz, stress).
    SideEffectingNetwork,
    /// Local file or domain-specific operations (DB, mobile, reports).
    LocalFileDomain,
    /// Read-only analysis (explain, AI analyze).
    PassiveAnalytical,
    /// Configuration, help, diagnostics (config, doctor, plan).
    ConfigOutputHelper,
    /// Server daemons (REST, MCP, gRPC, agent).
    FrontendServer,
    /// Commands with no metadata or unique dispatch needs.
    LegacySpecial,
}

impl CommandCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SideEffectingNetwork => "side-effecting-network",
            Self::LocalFileDomain => "local-file-domain",
            Self::PassiveAnalytical => "passive-analytical",
            Self::ConfigOutputHelper => "config-output-helper",
            Self::FrontendServer => "frontend-server",
            Self::LegacySpecial => "legacy-special",
        }
    }
}

/// Dispatch mode for a registered command.
///
/// Phase C convergence: all operation-backed commands use `RegistryBacked`
/// (canonical `OperationMetadata` → descriptor → `EnforcementContext` →
/// canonical dispatcher). The transitional `LegacyWrapped` mode has been
/// removed. `HelperOnly`, `ServerLifecycle`, and `CatalogOnly` remain for
/// genuinely non-operation commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandDispatchMode {
    /// Canonical operation-backed dispatch via registry metadata.
    RegistryBacked,
    /// Listed for discoverability but never dispatched (catalog entries).
    CatalogOnly,
    /// Server lifecycle command (serve, mcp-serve, agent, grpc, etc.).
    ServerLifecycle,
    /// Read-only helper/diagnostic (config, doctor, plan, preflight, etc.).
    HelperOnly,
}

/// Static metadata for a registered command.
///
/// Registry entries do **not** authorize operations. They provide metadata for
/// descriptor generation, diagnostics, and documentation. Authorization remains
/// the responsibility of `EnforcementContext::evaluate()`.
pub struct CommandRegistration {
    /// Stable command ID matching the CLI subcommand name.
    pub command_id: &'static str,
    /// Canonical operation ID in `ALL_OPERATION_METADATA`, if applicable.
    /// `None` for config/helper/server commands that have no operation metadata.
    pub operation_id: Option<&'static str>,
    /// Human-readable display name.
    pub display_name: &'static str,
    /// Command category for classification.
    pub category: CommandCategory,
    /// Feature gate required to compile/use this command, if any.
    pub feature: Option<&'static str>,
    /// Whether this command appears as a CLI command/help target.
    pub cli_visible: bool,
    /// Whether this command should appear in TUI tab listings.
    pub tui_visible: bool,
    /// Whether this command may be exposed through MCP/REST/gRPC/agent.
    pub programmatic_visible: bool,
    /// Whether this command is intended for direct CLI/operator invocation only
    /// (helper/config/report-style commands that should not appear in TUI or
    /// programmatic surfaces). This does **not** apply to all human-interactive
    /// surfaces; TUI manual actions use `tui_visible`, not this flag.
    pub cli_interactive_only: bool,
    /// How this command is dispatched. All operation-backed commands
    /// (`operation_id.is_some()`) use `RegistryBacked`.
    pub dispatch_mode: CommandDispatchMode,
}

impl CommandRegistration {
    /// Look up the `OperationMetadata` for this command, if it has an `operation_id`.
    pub fn metadata(&self) -> Option<&'static OperationMetadata> {
        self.operation_id.and_then(metadata_for_tool_id)
    }

    /// Build an `OperationDescriptor` from the registered metadata, if available.
    ///
    /// Returns `None` if the command has no `operation_id` (config/helper/server).
    pub fn build_descriptor(&self, target: Option<String>) -> Option<OperationDescriptor> {
        self.metadata().map(|m| m.descriptor_for_target(target))
    }
}

/// All registered commands. Static, inspectable, no runtime I/O.
///
/// Commands without `operation_id` (config, helper, server) are included for
/// completeness but do not participate in metadata-driven dispatch.
pub const REGISTERED_COMMANDS: &[CommandRegistration] = &[
    // ── Phase 6 pilot: registry-backed commands ──
    CommandRegistration {
        command_id: "recon",
        operation_id: Some("recon"),
        display_name: "Reconnaissance",
        category: CommandCategory::SideEffectingNetwork,
        feature: None,
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "scan-ports",
        operation_id: Some("scan-ports"),
        display_name: "Port Scan",
        category: CommandCategory::SideEffectingNetwork,
        feature: None,
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "scan-endpoints",
        operation_id: Some("scan-endpoints"),
        display_name: "Endpoint Discovery",
        category: CommandCategory::SideEffectingNetwork,
        feature: None,
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "fingerprint",
        operation_id: Some("fingerprint"),
        display_name: "Service Fingerprint",
        category: CommandCategory::SideEffectingNetwork,
        feature: None,
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    // ── Canonical operation-backed commands ──
    // All operation-backed commands resolve through `OperationMetadata`.
    // Multiplexers (mobile static/dynamic, packet icmp/traceroute/capture)
    // resolve a canonical operation per execution branch before approval.
    CommandRegistration {
        command_id: "scan",
        operation_id: Some("pipeline"),
        display_name: "Security Pipeline",
        category: CommandCategory::SideEffectingNetwork,
        feature: None,
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "resume",
        operation_id: Some("pipeline"),
        display_name: "Security Pipeline",
        category: CommandCategory::SideEffectingNetwork,
        feature: None,
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "fuzz",
        operation_id: Some("fuzz"),
        display_name: "Fuzzing",
        category: CommandCategory::SideEffectingNetwork,
        feature: None,
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "waf",
        operation_id: Some("waf-detect"),
        display_name: "WAF Detection",
        category: CommandCategory::SideEffectingNetwork,
        feature: None,
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "waf-regression",
        operation_id: Some("waf-regression"),
        display_name: "WAF Regression",
        category: CommandCategory::SideEffectingNetwork,
        feature: None,
        cli_visible: false,
        tui_visible: true,
        programmatic_visible: true,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "waf-stress",
        operation_id: Some("waf-stress"),
        display_name: "WAF Stress Test",
        category: CommandCategory::SideEffectingNetwork,
        feature: None,
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "graphql",
        operation_id: Some("graphql"),
        display_name: "GraphQL Fuzzing",
        category: CommandCategory::SideEffectingNetwork,
        feature: None,
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "oauth",
        operation_id: Some("oauth"),
        display_name: "OAuth Testing",
        category: CommandCategory::SideEffectingNetwork,
        feature: None,
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "auth-test",
        operation_id: Some("auth-test"),
        display_name: "Authentication Testing",
        category: CommandCategory::SideEffectingNetwork,
        feature: None,
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "load",
        operation_id: Some("load-test"),
        display_name: "Load Test",
        category: CommandCategory::SideEffectingNetwork,
        feature: None,
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "stress",
        operation_id: Some("stress-test"),
        display_name: "Stress Test",
        category: CommandCategory::SideEffectingNetwork,
        feature: Some("stress-testing"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "packet",
        operation_id: Some("packet"),
        display_name: "Raw Packet",
        category: CommandCategory::SideEffectingNetwork,
        feature: Some("packet-inspection"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "icmp",
        operation_id: Some("packet"),
        display_name: "Raw Packet",
        category: CommandCategory::SideEffectingNetwork,
        feature: Some("packet-inspection"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "traceroute",
        operation_id: Some("packet"),
        display_name: "Raw Packet",
        category: CommandCategory::SideEffectingNetwork,
        feature: Some("packet-inspection"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "nse",
        operation_id: Some("nse"),
        display_name: "NSE Scripts",
        category: CommandCategory::SideEffectingNetwork,
        feature: Some("nse"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "hunt",
        operation_id: Some("hunt"),
        display_name: "Vulnerability Hunting",
        category: CommandCategory::SideEffectingNetwork,
        feature: Some("advanced-hunting"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "evasion",
        operation_id: Some("evasion"),
        display_name: "Evasion Detection",
        category: CommandCategory::SideEffectingNetwork,
        feature: Some("evasion"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "postex",
        operation_id: Some("postex"),
        display_name: "Post-Exploitation",
        category: CommandCategory::SideEffectingNetwork,
        feature: Some("postex"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "c2",
        operation_id: Some("c2"),
        display_name: "C2 Simulation",
        category: CommandCategory::SideEffectingNetwork,
        feature: Some("c2"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "proxy-intercept",
        operation_id: Some("proxy-intercept"),
        display_name: "Traffic Interception",
        category: CommandCategory::SideEffectingNetwork,
        feature: Some("web-proxy"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "wireless",
        operation_id: Some("wireless"),
        display_name: "Wireless Scanning",
        category: CommandCategory::SideEffectingNetwork,
        feature: Some("wireless"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "wireless-deauth",
        operation_id: Some("wireless-deauth"),
        display_name: "Wireless Deauth Attack",
        category: CommandCategory::SideEffectingNetwork,
        feature: Some("wireless-advanced"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "wireless-inventory",
        operation_id: Some("wireless-inventory"),
        display_name: "Wireless Adapter Inventory",
        category: CommandCategory::SideEffectingNetwork,
        feature: Some("wireless"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: true,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "lan-discover",
        operation_id: Some("lan-discover"),
        display_name: "LAN Device Discovery",
        category: CommandCategory::SideEffectingNetwork,
        feature: Some("wireless"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: true,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "dhcp-rogue-check",
        operation_id: Some("dhcp-rogue-check"),
        display_name: "Rogue DHCP Check",
        category: CommandCategory::SideEffectingNetwork,
        feature: Some("wireless"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: true,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "dns-trust-check",
        operation_id: Some("dns-trust-check"),
        display_name: "DNS Trust Check",
        category: CommandCategory::SideEffectingNetwork,
        feature: Some("wireless"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: true,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "lan-exposed-services",
        operation_id: Some("lan-exposed-services"),
        display_name: "LAN Exposed Services",
        category: CommandCategory::SideEffectingNetwork,
        feature: Some("wireless"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: true,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "lan-scan",
        operation_id: Some("lan-scan"),
        display_name: "LAN Network Scan",
        category: CommandCategory::SideEffectingNetwork,
        feature: Some("wireless"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: true,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "ble-scan",
        operation_id: Some("ble-scan"),
        display_name: "BLE Device Discovery",
        category: CommandCategory::SideEffectingNetwork,
        feature: Some("wireless"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: true,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "browser",
        operation_id: Some("browser"),
        display_name: "Headless Browser",
        category: CommandCategory::SideEffectingNetwork,
        feature: Some("headless-browser"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "mobile",
        operation_id: Some("mobile-static"),
        display_name: "Mobile Static Analysis",
        category: CommandCategory::LocalFileDomain,
        feature: Some("mobile"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "mobile-dynamic",
        operation_id: Some("mobile-dynamic"),
        display_name: "Mobile Dynamic Analysis",
        category: CommandCategory::LocalFileDomain,
        feature: Some("mobile-dynamic"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    CommandRegistration {
        command_id: "db",
        operation_id: Some("db-pentest"),
        display_name: "Database Pentesting",
        category: CommandCategory::LocalFileDomain,
        feature: Some("db-pentest"),
        cli_visible: true,
        tui_visible: true,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::RegistryBacked,
    },
    // ── Config/helper commands ──
    CommandRegistration {
        command_id: "plan",
        operation_id: None,
        display_name: "Plan",
        category: CommandCategory::ConfigOutputHelper,
        feature: None,
        cli_visible: true,
        tui_visible: false,
        programmatic_visible: false,
        cli_interactive_only: true,
        dispatch_mode: CommandDispatchMode::HelperOnly,
    },
    CommandRegistration {
        command_id: "preflight",
        operation_id: None,
        display_name: "Preflight",
        category: CommandCategory::ConfigOutputHelper,
        feature: None,
        cli_visible: true,
        tui_visible: false,
        programmatic_visible: false,
        cli_interactive_only: true,
        dispatch_mode: CommandDispatchMode::HelperOnly,
    },
    CommandRegistration {
        command_id: "ci",
        operation_id: None,
        display_name: "CI",
        category: CommandCategory::ConfigOutputHelper,
        feature: None,
        cli_visible: true,
        tui_visible: false,
        programmatic_visible: false,
        cli_interactive_only: true,
        dispatch_mode: CommandDispatchMode::HelperOnly,
    },
    CommandRegistration {
        command_id: "config",
        operation_id: None,
        display_name: "Config",
        category: CommandCategory::ConfigOutputHelper,
        feature: None,
        cli_visible: true,
        tui_visible: false,
        programmatic_visible: false,
        cli_interactive_only: true,
        dispatch_mode: CommandDispatchMode::HelperOnly,
    },
    CommandRegistration {
        command_id: "doctor",
        operation_id: None,
        display_name: "Doctor",
        category: CommandCategory::ConfigOutputHelper,
        feature: None,
        cli_visible: true,
        tui_visible: false,
        programmatic_visible: false,
        cli_interactive_only: true,
        dispatch_mode: CommandDispatchMode::HelperOnly,
    },
    // ── Passive analytical commands ──
    CommandRegistration {
        command_id: "policy-explain",
        operation_id: None,
        display_name: "Policy Explain",
        category: CommandCategory::PassiveAnalytical,
        feature: None,
        cli_visible: true,
        tui_visible: false,
        programmatic_visible: false,
        cli_interactive_only: true,
        dispatch_mode: CommandDispatchMode::HelperOnly,
    },
    CommandRegistration {
        command_id: "scope-explain",
        operation_id: None,
        display_name: "Scope Explain",
        category: CommandCategory::PassiveAnalytical,
        feature: None,
        cli_visible: true,
        tui_visible: false,
        programmatic_visible: false,
        cli_interactive_only: true,
        dispatch_mode: CommandDispatchMode::HelperOnly,
    },
    CommandRegistration {
        command_id: "ai-analyze",
        operation_id: None,
        display_name: "AI Analyze",
        category: CommandCategory::PassiveAnalytical,
        feature: Some("ai-integration"),
        cli_visible: true,
        tui_visible: false,
        programmatic_visible: false,
        cli_interactive_only: true,
        dispatch_mode: CommandDispatchMode::HelperOnly,
    },
    // ── Server commands ──
    CommandRegistration {
        command_id: "serve",
        operation_id: None,
        display_name: "REST Server",
        category: CommandCategory::FrontendServer,
        feature: Some("rest-api"),
        cli_visible: true,
        tui_visible: false,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::ServerLifecycle,
    },
    CommandRegistration {
        command_id: "mcp-serve",
        operation_id: None,
        display_name: "MCP Server",
        category: CommandCategory::FrontendServer,
        feature: Some("rest-api"),
        cli_visible: true,
        tui_visible: false,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::ServerLifecycle,
    },
    CommandRegistration {
        command_id: "agent",
        operation_id: None,
        display_name: "Agent",
        category: CommandCategory::FrontendServer,
        feature: Some("rest-api"),
        cli_visible: true,
        tui_visible: false,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::ServerLifecycle,
    },
    CommandRegistration {
        command_id: "grpc",
        operation_id: None,
        display_name: "gRPC Server",
        category: CommandCategory::FrontendServer,
        feature: Some("grpc-api"),
        cli_visible: true,
        tui_visible: false,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::ServerLifecycle,
    },
    CommandRegistration {
        command_id: "cluster",
        operation_id: None,
        display_name: "Cluster",
        category: CommandCategory::FrontendServer,
        feature: None,
        cli_visible: true,
        tui_visible: false,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::ServerLifecycle,
    },
    CommandRegistration {
        command_id: "remote-serve",
        operation_id: None,
        display_name: "Remote",
        category: CommandCategory::FrontendServer,
        feature: None,
        cli_visible: true,
        tui_visible: false,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::ServerLifecycle,
    },
    CommandRegistration {
        command_id: "exec",
        operation_id: None,
        display_name: "Exec",
        category: CommandCategory::FrontendServer,
        feature: None,
        cli_visible: true,
        tui_visible: false,
        programmatic_visible: false,
        cli_interactive_only: false,
        dispatch_mode: CommandDispatchMode::ServerLifecycle,
    },
    // ── Report/vuln/storage/sbom/notify ──
    CommandRegistration {
        command_id: "report",
        operation_id: None,
        display_name: "Report",
        category: CommandCategory::LocalFileDomain,
        feature: None,
        cli_visible: true,
        tui_visible: false,
        programmatic_visible: false,
        cli_interactive_only: true,
        dispatch_mode: CommandDispatchMode::HelperOnly,
    },
    CommandRegistration {
        command_id: "vuln",
        operation_id: None,
        display_name: "Vulnerability Management",
        category: CommandCategory::ConfigOutputHelper,
        feature: None,
        cli_visible: true,
        tui_visible: false,
        programmatic_visible: false,
        cli_interactive_only: true,
        dispatch_mode: CommandDispatchMode::HelperOnly,
    },
    CommandRegistration {
        command_id: "storage",
        operation_id: None,
        display_name: "Storage",
        category: CommandCategory::LocalFileDomain,
        feature: Some("database"),
        cli_visible: true,
        tui_visible: false,
        programmatic_visible: false,
        cli_interactive_only: true,
        dispatch_mode: CommandDispatchMode::HelperOnly,
    },
    CommandRegistration {
        command_id: "sbom",
        operation_id: None,
        display_name: "SBOM",
        category: CommandCategory::LocalFileDomain,
        feature: Some("sbom"),
        cli_visible: true,
        tui_visible: false,
        programmatic_visible: false,
        cli_interactive_only: true,
        dispatch_mode: CommandDispatchMode::HelperOnly,
    },
    CommandRegistration {
        command_id: "notify",
        operation_id: None,
        display_name: "Notify",
        category: CommandCategory::ConfigOutputHelper,
        feature: None,
        cli_visible: true,
        tui_visible: false,
        programmatic_visible: false,
        cli_interactive_only: true,
        dispatch_mode: CommandDispatchMode::HelperOnly,
    },
];

/// Look up a command registration by command ID.
pub fn lookup_command(command_id: &str) -> Option<&'static CommandRegistration> {
    REGISTERED_COMMANDS
        .iter()
        .find(|r| r.command_id == command_id)
}

/// Build an `OperationDescriptor` for a command by its ID and target.
///
/// Returns `None` if the command has no operation metadata (config/helper/server).
pub fn build_descriptor_for_command(
    command_id: &str,
    target: Option<String>,
) -> Option<OperationDescriptor> {
    lookup_command(command_id).and_then(|reg| reg.build_descriptor(target))
}

/// Get all registered command IDs.
pub fn all_command_ids() -> Vec<&'static str> {
    REGISTERED_COMMANDS.iter().map(|r| r.command_id).collect()
}

/// Get all registered command IDs that are visible in TUI.
pub fn tui_visible_command_ids() -> Vec<&'static str> {
    REGISTERED_COMMANDS
        .iter()
        .filter(|r| r.tui_visible)
        .map(|r| r.command_id)
        .collect()
}

/// Get all registered command IDs that are CLI-helper interactive only
/// (not TUI-visible and not exposed programmatically).
pub fn cli_interactive_only_command_ids() -> Vec<&'static str> {
    REGISTERED_COMMANDS
        .iter()
        .filter(|r| r.cli_interactive_only)
        .map(|r| r.command_id)
        .collect()
}

/// Get all registered command IDs that use registry-backed dispatch.
///
/// Phase C convergence: this is exactly the set of operation-backed commands
/// (`operation_id.is_some()` with `RegistryBacked` dispatch).
pub fn registry_backed_command_ids() -> Vec<&'static str> {
    REGISTERED_COMMANDS
        .iter()
        .filter(|r| matches!(r.dispatch_mode, CommandDispatchMode::RegistryBacked))
        .map(|r| r.command_id)
        .collect()
}

/// Get all registered command IDs that are operation-backed (canonical
/// `OperationMetadata` dispatch).
pub fn operation_backed_command_ids() -> Vec<&'static str> {
    REGISTERED_COMMANDS
        .iter()
        .filter(|r| r.operation_id.is_some())
        .map(|r| r.command_id)
        .collect()
}

/// Suggest similar command IDs for an unknown command (simple edit distance).
pub fn suggest_command(unknown: &str) -> Vec<&'static str> {
    let mut suggestions: Vec<(&'static str, usize)> = REGISTERED_COMMANDS
        .iter()
        .map(|r| (r.command_id, edit_distance(unknown, r.command_id)))
        .filter(|(_, d)| *d <= 3)
        .collect();
    suggestions.sort_by_key(|(_, d)| *d);
    suggestions.into_iter().map(|(id, _)| id).collect()
}

/// Simple Levenshtein edit distance for command suggestions.
fn edit_distance(a: &str, b: &str) -> usize {
    let a_len = a.len();
    let b_len = b.len();
    let mut matrix = vec![vec![0usize; b_len + 1]; a_len + 1];

    for (i, row) in matrix.iter_mut().enumerate().take(a_len + 1) {
        row[0] = i;
    }
    for (j, cell) in matrix[0].iter_mut().enumerate().take(b_len + 1) {
        *cell = j;
    }

    for i in 1..=a_len {
        for j in 1..=b_len {
            let cost = if a.as_bytes()[i - 1] == b.as_bytes()[j - 1] {
                0
            } else {
                1
            };
            matrix[i][j] = (matrix[i - 1][j] + 1)
                .min(matrix[i][j - 1] + 1)
                .min(matrix[i - 1][j - 1] + cost);
        }
    }

    matrix[a_len][b_len]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_entries_have_unique_command_ids() {
        let mut seen = rustc_hash::FxHashSet::default();
        for reg in REGISTERED_COMMANDS {
            assert!(
                seen.insert(reg.command_id),
                "duplicate command id: {}",
                reg.command_id
            );
        }
    }

    #[test]
    fn registry_entries_with_operation_id_resolve_to_metadata() {
        for reg in REGISTERED_COMMANDS {
            if let Some(op_id) = reg.operation_id {
                assert!(
                    metadata_for_tool_id(op_id).is_some(),
                    "Command '{}' has operation_id '{}' but no matching OperationMetadata",
                    reg.command_id,
                    op_id
                );
            }
        }
    }

    /// Verify that operation-backed commands derive display_name and feature
    /// from canonical OperationMetadata. This is the construction test that
    /// replaces snapshot-based consistency checks.
    #[test]
    fn operation_backed_commands_match_metadata() {
        for reg in REGISTERED_COMMANDS {
            if let Some(op_id) = reg.operation_id {
                if let Some(meta) = metadata_for_tool_id(op_id) {
                    assert_eq!(
                        reg.display_name, meta.display_name,
                        "Command '{}' display_name '{}' != metadata '{}' for operation '{}'",
                        reg.command_id, reg.display_name, meta.display_name, op_id
                    );
                    assert_eq!(
                        reg.feature,
                        meta.derive_command_feature(),
                        "Command '{}' feature {:?} != metadata {:?} for operation '{}'",
                        reg.command_id,
                        reg.feature,
                        meta.derive_command_feature(),
                        op_id
                    );
                }
            }
        }
    }

    #[test]
    fn feature_gated_entries_declare_feature() {
        for reg in REGISTERED_COMMANDS {
            if let Some(feature) = reg.feature {
                assert!(
                    !feature.is_empty(),
                    "Command '{}' has empty feature gate",
                    reg.command_id
                );
            }
        }
    }

    #[test]
    fn cli_interactive_only_not_programmatic() {
        for reg in REGISTERED_COMMANDS {
            if reg.cli_interactive_only {
                assert!(
                    !reg.programmatic_visible,
                    "Command '{}' is cli_interactive_only but programmatic_visible",
                    reg.command_id
                );
            }
        }
    }

    #[test]
    fn operation_backed_commands_use_registry_backed_dispatch() {
        // Phase C convergence: every operation-backed command must use
        // canonical `RegistryBacked` dispatch. No permanent `LegacyWrapped`
        // operation dispatch remains.
        for reg in REGISTERED_COMMANDS {
            if reg.operation_id.is_some() {
                assert!(
                    matches!(reg.dispatch_mode, CommandDispatchMode::RegistryBacked),
                    "Operation-backed command '{}' must use RegistryBacked dispatch",
                    reg.command_id
                );
            }
        }
    }

    #[test]
    fn entries_without_operation_id_not_registry_backed() {
        for reg in REGISTERED_COMMANDS {
            if reg.operation_id.is_none() {
                assert!(
                    !matches!(reg.dispatch_mode, CommandDispatchMode::RegistryBacked),
                    "Command '{}' has no operation_id but uses RegistryBacked dispatch",
                    reg.command_id
                );
            }
        }
    }

    #[test]
    fn command_ids_match_cli_variants() {
        let ids = all_command_ids();
        assert!(ids.contains(&"recon"));
        assert!(ids.contains(&"scan-ports"));
        assert!(ids.contains(&"scan-endpoints"));
        assert!(ids.contains(&"fingerprint"));
        assert!(ids.contains(&"fuzz"));
        assert!(ids.contains(&"scan"));
    }

    #[test]
    fn lookup_returns_correct_entry() {
        let recon = lookup_command("recon").expect("recon should be registered");
        assert_eq!(recon.command_id, "recon");
        assert_eq!(recon.operation_id, Some("recon"));
        assert_eq!(recon.category, CommandCategory::SideEffectingNetwork);
    }

    #[test]
    fn lookup_unknown_returns_none() {
        assert!(lookup_command("nonexistent-command").is_none());
    }

    #[test]
    fn build_descriptor_returns_metadata_descriptor() {
        let desc = build_descriptor_for_command("recon", Some("example.com".to_string()));
        assert!(desc.is_some());
        let desc = desc.unwrap();
        assert_eq!(desc.operation, "recon");
    }

    #[test]
    fn build_descriptor_no_operation_returns_none() {
        let desc = build_descriptor_for_command("config", None);
        assert!(desc.is_none());
    }

    #[test]
    fn suggest_command_returns_close_matches() {
        let suggestions = suggest_command("scan-port");
        assert!(suggestions.contains(&"scan-ports"));
    }

    #[test]
    fn suggest_command_returns_empty_for_distant_input() {
        let suggestions = suggest_command("zzzzzzzzz");
        assert!(suggestions.is_empty());
    }

    #[test]
    fn edit_distance_basic_cases() {
        assert_eq!(edit_distance("", ""), 0);
        assert_eq!(edit_distance("abc", "abc"), 0);
        assert_eq!(edit_distance("abc", "ab"), 1);
        assert_eq!(edit_distance("abc", "axc"), 1);
    }

    #[test]
    fn tui_visible_excludes_cli_interactive_only() {
        for reg in REGISTERED_COMMANDS {
            if reg.cli_interactive_only {
                assert!(
                    !reg.tui_visible,
                    "cli_interactive_only command '{}' should not be tui_visible",
                    reg.command_id
                );
            }
        }
    }

    /// Documents that TUI-visible manual commands remain supported and are
    /// distinct from CLI-helper-only commands. The two intent categories
    /// must not be conflated: manual side-effecting commands are still
    /// allowed to be tui_visible; only CLI-helper commands are not.
    #[test]
    fn tui_visible_commands_can_be_manual_operator_actions() {
        let recon = lookup_command("recon").expect("recon should be registered");
        assert!(recon.tui_visible, "recon should be tui_visible");
        assert!(
            !recon.cli_interactive_only,
            "recon is a manual operator action, not cli_interactive_only"
        );

        let scan_ports = lookup_command("scan-ports").expect("scan-ports should be registered");
        assert!(scan_ports.tui_visible, "scan-ports should be tui_visible");
        assert!(
            !scan_ports.cli_interactive_only,
            "scan-ports is a manual operator action, not cli_interactive_only"
        );
    }

    #[test]
    fn category_as_str_is_stable() {
        assert_eq!(
            CommandCategory::SideEffectingNetwork.as_str(),
            "side-effecting-network"
        );
        assert_eq!(
            CommandCategory::LocalFileDomain.as_str(),
            "local-file-domain"
        );
        assert_eq!(
            CommandCategory::PassiveAnalytical.as_str(),
            "passive-analytical"
        );
        assert_eq!(
            CommandCategory::ConfigOutputHelper.as_str(),
            "config-output-helper"
        );
        assert_eq!(CommandCategory::FrontendServer.as_str(), "frontend-server");
        assert_eq!(CommandCategory::LegacySpecial.as_str(), "legacy-special");
    }
}
