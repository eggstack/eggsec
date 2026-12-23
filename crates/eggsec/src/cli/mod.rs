use clap::{Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

pub mod audit;
pub mod auth;
#[cfg(feature = "wireless")]
pub mod ble;
#[cfg(feature = "headless-browser")]
pub mod browser;
#[cfg(feature = "c2")]
pub mod c2;
pub mod ci;
pub mod cluster;
#[cfg(feature = "db-pentest")]
pub mod db_pentest;
pub mod device;
#[cfg(feature = "evasion")]
pub mod evasion;
pub mod explain;
pub mod fuzz;
pub mod http;
#[cfg(feature = "advanced-hunting")]
pub mod hunt;
#[cfg(feature = "wireless")]
pub mod lan;
pub mod misc;
#[cfg(feature = "mobile")]
pub mod mobile;
pub mod packet;
pub mod plan;
#[cfg(feature = "postex")]
pub mod postex;
pub mod preflight;
pub mod scan;
pub use device::*;
pub mod storage;
pub mod stress;
pub(crate) mod timeout;
pub mod vuln;
#[cfg(feature = "web-proxy")]
pub mod web_proxy;
#[cfg(feature = "wireless")]
pub mod wireless;

pub use audit::*;
pub use ci::*;
pub use cluster::*;
pub use explain::*;
pub use fuzz::*;
pub use http::*;
#[cfg(feature = "advanced-hunting")]
pub use hunt::*;
pub use misc::*;
pub use packet::*;
pub use plan::*;
pub use preflight::*;
pub use scan::*;
pub use storage::*;
pub use vuln::*;

#[cfg(feature = "stress-testing")]
pub use stress::*;

#[cfg(feature = "wireless")]
pub use wireless::*;

#[cfg(feature = "headless-browser")]
pub use browser::*;

#[cfg(feature = "mobile")]
pub use mobile::*;

#[cfg(feature = "db-pentest")]
pub use db_pentest::*;

#[cfg(feature = "evasion")]
pub use evasion::*;

#[cfg(feature = "c2")]
pub use c2::*;
#[cfg(feature = "postex")]
pub use postex::*;
#[cfg(feature = "web-proxy")]
pub use web_proxy::*;

#[cfg(feature = "ai-integration")]
pub mod ai_analyze;
#[cfg(feature = "ai-integration")]
pub use ai_analyze::*;
pub use auth::*;

#[cfg(feature = "rest-api")]
pub mod agent;
#[cfg(feature = "rest-api")]
pub use agent::*;

const POLICY_EXPLAIN_ABOUT: &str = r#"Explain policy decisions for a target and profile

Evaluates what would happen if you ran a given profile against a target,
without sending any network traffic. Shows operation mode, risk level,
intended use, scope matching, required features, and any policy blocks.

Examples:
  eggsec policy-explain --target http://127.0.0.1:8080 --profile waf-regression
  eggsec policy-explain --target http://127.0.0.1:8080 --profile defense-lab --json
"#;

const SCOPE_EXPLAIN_ABOUT: &str = r#"Explain scope matching for a target

Evaluates whether a target falls within the configured scope, without
sending any network traffic. Shows rule matches, exclusions, and
private-IP detection.

Examples:
  eggsec scope-explain --target 10.0.0.5
  eggsec scope-explain --target example.com --json
"#;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const HELP_AFTER: &str = r#"
OPERATING MODES:
  Standard Assessment  - Scoped recon, scanning, fuzzing, API testing, WAF detection
  Defense Lab          - Local/private-scope WAF and distributed-system validation
  Hazardous Lab        - Raw packets, flood stress, proxy rotation, protocol edge cases

COMMANDS:
  Scan ports:        eggsec scan-ports 192.168.1.1 -p 1-1000
  Fuzz endpoints:    eggsec fuzz https://example.com/api -t sqli
  Detect WAF:        eggsec waf https://example.com
  Auth testing:      eggsec auth-test https://example.com/login --all
  MCP for coding:    eggsec codegg-mcp
  Policy explain:    eggsec policy-explain --target http://127.0.0.1:8080 --profile defense-lab
  Scope explain:     eggsec scope-explain --target 192.168.1.1

See https://github.com/eggstack/eggsec#readme for full documentation.
"#;

#[derive(Parser)]
#[command(name = "eggsec")]
#[command(about = "Security testing and defense-validation toolkit")]
#[command(version = VERSION, long_about = None)]
#[command(after_help = HELP_AFTER)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,

    #[arg(long, global = true, help = "Output in JSON format")]
    pub json: bool,

    #[arg(long, global = true, help = "Configuration file path")]
    pub config: Option<String>,

    #[arg(long, global = true, help = "Scope file path")]
    pub scope: Option<String>,

    #[arg(
        long,
        global = true,
        help = "Enforce strict scope rules (deny out-of-scope targets instead of warning)"
    )]
    pub strict_scope: bool,

    // --- Manual discretion overrides (honored only for ManualPermissive / default CLI/TUI) ---
    // --yes is narrow (low-risk scope prompts only). High-risk/exclusions/private/redirect/nonbaseline require specific --allow-* flags.
    // These are ignored or rejected under --strict-scope, CI, MCP, and agent paths.
    #[arg(
        long,
        short = 'y',
        global = true,
        help = "Assume yes to low-risk manual confirmation prompts (out-of-scope, target-expansion only). Does not authorize high-risk, explicit exclusions, non-baseline capabilities, private-resolution, or cross-host redirects. Use specific --allow-* flags for those classes. Manual-only."
    )]
    pub yes: bool,

    #[arg(
        long,
        global = true,
        help = "Allow operations on targets outside configured scope (manual-only)"
    )]
    pub allow_out_of_scope: bool,

    #[arg(
        long,
        global = true,
        help = "Allow operations on explicitly excluded targets (manual-only)"
    )]
    pub allow_excluded_target: bool,

    #[arg(
        long,
        global = true,
        help = "Allow high-risk operations (intrusive, stress, load, raw packet, credential, exploit-adjacent, remote, db-pentest) (manual-only)"
    )]
    pub allow_high_risk: bool,

    #[arg(
        long,
        global = true,
        help = "Allow direct database pentesting (lab/defense use only). Required for non-dry-run db pentest operations. (manual-only)"
    )]
    pub allow_db_pentest: bool,

    #[arg(
        long,
        global = true,
        help = "Allow traffic interception / MITM proxy operations (narrow override, audited)"
    )]
    pub allow_web_proxy: bool,

    #[arg(
        long,
        global = true,
        help = "Allow non-baseline capabilities (manual-only)"
    )]
    pub allow_nonbaseline_capability: bool,

    #[arg(
        long,
        global = true,
        help = "Allow target resolution to private/loopback addresses when detected (manual-only)"
    )]
    pub allow_private_resolution: bool,

    #[arg(
        long,
        global = true,
        help = "Allow cross-host redirect/canonicalization boundary changes (manual-only)"
    )]
    pub allow_cross_host_redirect: bool,

    #[arg(
        long,
        global = true,
        help = "Reason for manual override (recorded for audit)"
    )]
    pub manual_override_reason: Option<String>,

    #[arg(long, help = "Generate default configuration file to stdout")]
    pub generate_config: bool,

    #[arg(long, help = "Generate shell completion scripts", value_enum)]
    pub generate_shell_completion: Option<Shell>,

    // --- TUI runtime mode (Phase 8) ---
    #[arg(
        long,
        global = true,
        value_name = "MODE",
        help = "TUI runtime backend: 'embedded' (default) or 'daemon'"
    )]
    pub runtime: Option<String>,

    #[arg(
        long,
        global = true,
        value_name = "PATH",
        default_value = "/tmp/eggsec-daemon.sock",
        help = "Unix socket path for daemon runtime mode"
    )]
    pub socket: String,

    #[arg(
        long,
        global = true,
        value_name = "ID",
        help = "Attach to an existing daemon session by ID"
    )]
    pub session: Option<String>,

    #[arg(long, global = true, help = "Create a new daemon session on attach")]
    pub new_session: bool,

    #[arg(long, global = true, help = "Attach to the most recent daemon session")]
    pub attach_latest: bool,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum Commands {
    // --- Scan operations ---
    #[command(about = "Scan ports on target host", long_about = SCAN_PORTS_ABOUT)]
    ScanPorts(PortScanArgs),
    #[command(about = "Discover sensitive HTTP endpoints", long_about = SCAN_ENDPOINTS_ABOUT)]
    ScanEndpoints(EndpointScanArgs),
    #[command(about = "Fingerprint services (AMAP-style)", long_about = FINGERPRINT_ABOUT)]
    Fingerprint(FingerprintArgs),
    #[command(about = "Run chained security assessment pipeline", long_about = SCAN_ABOUT)]
    Scan(ScanArgs),
    #[command(
        subcommand,
        about = "Authorized LAN/WAN device probes (existing scan operations)"
    )]
    Device(device::DeviceCommand),
    #[command(about = "Resume a previous scan from session file", long_about = RESUME_ABOUT)]
    Resume(ResumeArgs),

    // --- Hunt operations ---
    #[cfg(feature = "advanced-hunting")]
    #[command(about = "Run advanced vulnerability hunting", long_about = HUNT_ABOUT)]
    Hunt(HuntArgs),

    // --- Assessment operations ---
    #[command(about = "Fuzz target with security payloads", long_about = FUZZ_ABOUT)]
    Fuzz(FuzzArgs),
    #[command(about = "Evaluate WAF detection and evasion resistance", long_about = WAF_ABOUT)]
    Waf(WafArgs),
    #[command(about = "Comprehensive WAF stress testing", long_about = WAF_STRESS_ABOUT)]
    WafStress(WafStressArgs),
    #[command(about = "Validate GraphQL endpoint security controls", long_about = GRAPHQL_ABOUT)]
    Graphql(GraphQlArgs),
    // Canonical command is `oauth` (registry/TUI/operation id). Clap's default
    // kebab-case for `OAuth` would be `o-auth`; keep it as an alias so both
    // spellings work without a second canonical identity.
    #[command(
        name = "oauth",
        about = "Validate OAuth/OIDC endpoint security controls",
        long_about = OAUTH_ABOUT,
        alias = "o-auth"
    )]
    OAuth(OAuthArgs),
    #[command(about = "Validate authentication controls in authorized environments", long_about = AUTH_TEST_ABOUT)]
    AuthTest(AuthTestArgs),

    // --- Recon operations ---
    #[command(about = "Gather reconnaissance information", long_about = RECON_ABOUT)]
    Recon(ReconArgs),

    // --- Planning & CI ---
    #[command(about = "Preview execution plan without running it")]
    Plan(PlanArgs),
    #[command(about = "Preview enforcement decision without executing")]
    Preflight(PreflightArgs),
    #[command(about = "Run security checks in CI/CD mode")]
    Ci(CiArgs),
    #[command(about = "Validate configuration files", long_about = CONFIG_ABOUT)]
    Config(ConfigArgs),
    #[command(about = "Export and inspect the durable execution ledger")]
    Audit(AuditArgs),
    #[command(about = "Check system and runtime dependencies", long_about = DOCTOR_ABOUT)]
    Doctor(crate::cli::misc::DoctorArgs),
    #[command(
        about = "Explain policy decisions for a target and profile",
        long_about = POLICY_EXPLAIN_ABOUT
    )]
    PolicyExplain(PolicyExplainArgs),
    #[command(
        about = "Explain scope matching for a target",
        long_about = SCOPE_EXPLAIN_ABOUT
    )]
    ScopeExplain(ScopeExplainArgs),
    #[cfg(feature = "sbom")]
    #[command(about = "Generate SBOM and check supply chain security")]
    Sbom(SbomArgs),

    // --- Load testing ---
    #[command(about = "Run HTTP load test against target URL", long_about = LOAD_ABOUT)]
    Load(LoadArgs),

    // --- Tool operations ---
    #[cfg(feature = "packet-inspection")]
    #[command(about = "Packet inspection and analysis tools", long_about = PACKET_ABOUT)]
    Packet(PacketArgs),
    #[cfg(feature = "nse")]
    #[command(about = "Run Nmap NSE-compatible scripts through Eggsec's optional Lua/NSE compatibility runtime", long_about = NSE_ABOUT)]
    Nse(NseArgs),
    #[command(about = "Convert and generate security scan reports")]
    Report(ReportArgs),
    #[command(about = "Vulnerability management tools (CVSS scoring, triage, remediation)", long_about = VULN_ABOUT)]
    Vuln(VulnArgs),
    #[command(about = "Database storage and query operations", long_about = STORAGE_ABOUT)]
    Storage(StorageArgs),

    // --- Web proxy operations (standalone defense-lab) ---
    #[cfg(feature = "web-proxy")]
    #[command(
        about = "Interactive web proxy / traffic interception (defense-lab only)",
        long_about = "Start an interactive MITM proxy for capturing and inspecting HTTP/HTTPS traffic.\n\n\
                      WARNING: This tool is for authorized lab/defense environments only.\n\
                      Traffic interception may be illegal without proper authorization."
    )]
    ProxyIntercept(ProxyInterceptArgs),

    // --- Stress testing operations ---
    #[cfg(feature = "stress-testing")]
    #[command(about = "Run stress/load testing against target", long_about = STRESS_ABOUT)]
    Stress(StressArgs),
    #[cfg(feature = "stress-testing")]
    #[command(about = "Manage proxy pool and rotation", long_about = PROXY_ABOUT)]
    Proxy(ProxyArgs),
    #[cfg(feature = "stress-testing")]
    #[command(about = "Send ICMP echo probes to target host", long_about = ICMP_ABOUT)]
    Icmp(IcmpArgs),
    #[cfg(feature = "stress-testing")]
    #[command(about = "Trace network path to target host", long_about = TRACEROUTE_ABOUT)]
    Traceroute(TracerouteArgs),

    // --- Infrastructure operations ---
    #[command(about = "Manage distributed scanning cluster", long_about = CLUSTER_ABOUT)]
    Cluster(ClusterArgs),
    #[command(about = "Test and manage notifications", long_about = NOTIFY_ABOUT)]
    Notify(NotifyArgs),
    #[command(about = "Start remote listener for distributed commands", long_about = REMOTE_ABOUT)]
    Remote(RemoteArgs),
    #[command(about = "Execute commands on remote systems", long_about = EXEC_ABOUT)]
    Exec(ExecArgs),
    #[cfg(feature = "rest-api")]
    #[command(about = "Start REST API server for external tool integration")]
    Serve(ServeArgs),
    // No explicit alias: clap derives the name `mcp-serve` from the
    // `McpServe` variant, so declaring an alias equal to the name trips
    // clap's duplicate-name assert and panics on every parse in debug
    // builds. Pin by `no_subcommand_declares_alias_equal_to_own_name`.
    #[cfg(feature = "rest-api")]
    #[command(about = "Start MCP server for AI assistant integration")]
    McpServe(McpServeArgs),
    #[cfg(feature = "rest-api")]
    #[command(
        about = "Start MCP server for coding agent integration (stdio + coding-agent profile)",
        alias = "mcp-codegg"
    )]
    CodeggMcp(CodeggMcpArgs),

    // --- Agent orchestration ---
    // No explicit `agent` alias — see the `McpServe` note above.
    #[cfg(feature = "rest-api")]
    #[command(
        about = "Run security agent for scheduled assessments",
        long_about = AGENT_ABOUT
    )]
    Agent(AgentArgs),

    // --- AI operations ---
    #[cfg(feature = "ai-integration")]
    #[command(about = "Post-scan AI analysis of findings")]
    AiAnalyze(AiAnalyzeArgs),

    // --- Wireless operations ---
    #[cfg(feature = "wireless")]
    #[command(about = "Scan wireless networks for security issues", long_about = WIRELESS_ABOUT)]
    Wireless(WirelessArgs),
    #[cfg(feature = "wireless")]
    #[command(
        subcommand,
        about = "Discover hosts on the local LAN (ARP/neighbor inventory)"
    )]
    Lan(lan::LanCommand),
    #[cfg(feature = "wireless")]
    #[command(subcommand, about = "Bluetooth Low Energy device discovery")]
    Ble(ble::BleCommand),
    #[cfg(feature = "wireless")]
    #[command(
        name = "wireless-inventory",
        about = "List local Wi-Fi adapters and link state (Linux/macOS)"
    )]
    WirelessInventory(wireless::WirelessInventoryArgs),
    #[cfg(feature = "wireless")]
    #[command(
        name = "dhcp-rogue-check",
        about = "Detect multiple or suspicious DHCP servers on the joined LAN"
    )]
    DhcpRogueCheck(lan::DhcpRogueCheckArgs),
    #[cfg(feature = "wireless")]
    #[command(
        name = "dns-trust-check",
        about = "Compare system DNS answers against a reference resolver"
    )]
    DnsTrustCheck(lan::DnsTrustCheckArgs),
    #[cfg(feature = "wireless")]
    #[command(
        name = "lan-exposed-services",
        about = "Scoped read-only sweep of common risky LAN services"
    )]
    LanExposedServices(lan::LanExposedServicesArgs),
    #[cfg(feature = "wireless")]
    #[command(
        name = "lan-scan",
        about = "Active LAN discovery plus port and service inventory"
    )]
    LanScan(lan::LanScanArgs),

    // --- Browser operations ---
    #[cfg(feature = "headless-browser")]
    #[command(about = "Run headless browser security testing", long_about = BROWSER_ABOUT)]
    Browser(BrowserArgs),

    // --- Mobile operations ---
    #[cfg(feature = "mobile")]
    #[command(about = "Static security analysis of Android APKs and iOS IPAs (lab/defense use only)", long_about = MOBILE_ABOUT)]
    Mobile(MobileArgs),

    // --- Evasion testing operations ---
    #[cfg(feature = "evasion")]
    #[command(about = "Validate detection of common evasion techniques (defense-lab only)", long_about = EVASION_ABOUT)]
    Evasion(EvasionArgs),

    // --- Post-exploitation simulation operations ---
    #[cfg(feature = "postex")]
    #[command(about = "Simulate post-exploitation techniques for defense validation (defense-lab only)", long_about = POSTEX_ABOUT)]
    Postex(PostexArgs),

    // --- C2 simulation operations ---
    #[cfg(feature = "c2")]
    #[command(about = "Simulate C2 operations for defense validation (defense-lab only)", long_about = C2_ABOUT)]
    C2(C2Args),

    // --- Database pentesting operations (standalone defense-lab) ---
    #[cfg(feature = "db-pentest")]
    #[command(subcommand, about = "Database pentesting (direct checks for authorized lab/defense instances only)", long_about = DB_PENTEST_ABOUT)]
    Db(DbCommand),

    // --- gRPC server ---
    #[cfg(feature = "grpc-api")]
    #[command(about = "Start gRPC server for external tool integration")]
    Grpc(GrpcServerArgs),

    // --- Daemon client commands ---
    #[cfg(feature = "daemon-client")]
    #[command(about = "Manage the eggsec daemon process")]
    Daemon(DaemonArgs),
    #[cfg(feature = "daemon-client")]
    #[command(about = "Manage daemon sessions")]
    Session(SessionArgs),
    #[cfg(feature = "daemon-client")]
    #[command(about = "Manage daemon tasks")]
    Task(TaskArgs),
}

impl Commands {
    /// Return the stable command ID string for this variant.
    ///
    /// Used by the command registry dispatch bridge to resolve metadata
    /// and by diagnostics for unknown-command suggestions.
    pub fn command_id(&self) -> &'static str {
        match self {
            Self::ScanPorts(_) => "scan-ports",
            Self::ScanEndpoints(_) => "scan-endpoints",
            Self::Fingerprint(_) => "fingerprint",
            Self::Scan(_) => "scan",
            Self::Device(_) => "device",
            Self::Resume(_) => "resume",
            Self::Recon(_) => "recon",
            Self::Plan(_) => "plan",
            Self::Preflight(_) => "preflight",
            Self::Ci(_) => "ci",
            Self::Config(_) => "config",
            Self::Audit(_) => "audit",
            Self::Doctor(_) => "doctor",
            Self::PolicyExplain(_) => "policy-explain",
            Self::ScopeExplain(_) => "scope-explain",
            Self::Load(_) => "load",
            Self::Fuzz(_) => "fuzz",
            Self::Waf(_) => "waf",
            Self::WafStress(_) => "waf-stress",
            Self::Graphql(_) => "graphql",
            Self::OAuth(_) => "oauth",
            Self::AuthTest(_) => "auth-test",
            Self::Report(_) => "report",
            Self::Vuln(_) => "vuln",
            Self::Storage(_) => "storage",
            Self::Cluster(_) => "cluster",
            Self::Notify(_) => "notify",
            Self::Remote(_) => "remote",
            Self::Exec(_) => "exec",
            #[cfg(feature = "grpc-api")]
            Self::Grpc(_) => "grpc",
            #[cfg(feature = "rest-api")]
            Self::Serve(_) => "serve",
            #[cfg(feature = "rest-api")]
            Self::McpServe(_) => "mcp-serve",
            // `codegg-mcp` is a distinct subcommand (alias `mcp-codegg`), not
            // an alias of `mcp-serve`; it only shares the registry entry.
            // Reporting the invoked spelling keeps trace/denial diagnostics
            // truthful about which surface actually ran.
            #[cfg(feature = "rest-api")]
            Self::CodeggMcp(_) => "codegg-mcp",
            #[cfg(feature = "rest-api")]
            Self::Agent(_) => "agent",
            #[cfg(feature = "ai-integration")]
            Self::AiAnalyze(_) => "ai-analyze",
            #[cfg(feature = "wireless")]
            Self::Wireless(_) => "wireless",
            #[cfg(feature = "wireless")]
            Self::Lan(_) => "lan",
            #[cfg(feature = "wireless")]
            Self::Ble(_) => "ble",
            #[cfg(feature = "wireless")]
            Self::WirelessInventory(_) => "wireless-inventory",
            #[cfg(feature = "wireless")]
            Self::DhcpRogueCheck(_) => "dhcp-rogue-check",
            #[cfg(feature = "wireless")]
            Self::DnsTrustCheck(_) => "dns-trust-check",
            #[cfg(feature = "wireless")]
            Self::LanExposedServices(_) => "lan-exposed-services",
            #[cfg(feature = "wireless")]
            Self::LanScan(_) => "lan-scan",
            #[cfg(feature = "headless-browser")]
            Self::Browser(_) => "browser",
            #[cfg(feature = "mobile")]
            Self::Mobile(_) => "mobile",
            #[cfg(feature = "evasion")]
            Self::Evasion(_) => "evasion",
            #[cfg(feature = "postex")]
            Self::Postex(_) => "postex",
            #[cfg(feature = "c2")]
            Self::C2(_) => "c2",
            #[cfg(feature = "db-pentest")]
            #[cfg(feature = "db-pentest")]
            Self::Db(_) => "db",
            #[cfg(feature = "nse")]
            Self::Nse(_) => "nse",
            #[cfg(feature = "advanced-hunting")]
            Self::Hunt(_) => "hunt",
            #[cfg(feature = "packet-inspection")]
            Self::Packet(_) => "packet",
            #[cfg(feature = "stress-testing")]
            Self::Icmp(_) => "icmp",
            #[cfg(feature = "stress-testing")]
            Self::Traceroute(_) => "traceroute",
            #[cfg(feature = "stress-testing")]
            Self::Stress(_) => "stress",
            #[cfg(feature = "stress-testing")]
            Self::Proxy(_) => "proxy",
            #[cfg(feature = "web-proxy")]
            Self::ProxyIntercept(_) => "proxy-intercept",
            #[cfg(feature = "sbom")]
            Self::Sbom(_) => "sbom",
            #[cfg(feature = "daemon-client")]
            Self::Daemon(_) => "daemon",
            #[cfg(feature = "daemon-client")]
            Self::Session(_) => "session",
            #[cfg(feature = "daemon-client")]
            Self::Task(_) => "task",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FuzzMode {
    Sequential,
    Burst,
    Adaptive,
}

impl std::fmt::Display for FuzzMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FuzzMode::Sequential => write!(f, "sequential"),
            FuzzMode::Burst => write!(f, "burst"),
            FuzzMode::Adaptive => write!(f, "adaptive"),
        }
    }
}

pub use crate::types::{CommonHttpArgs, OutputFormat, ScanProfile};

#[derive(clap::Args, Clone, Default)]
pub struct CommonHttpArgsCli {
    #[arg(long, help = "Skip TLS certificate verification")]
    pub insecure: bool,
    #[arg(long, help = "HTTP proxy URL (e.g., http://127.0.0.1:8080)")]
    pub proxy: Option<String>,
    #[arg(long, help = "Proxy authentication (user:pass)")]
    pub proxy_auth: Option<String>,
    #[arg(long, help = "Basic authentication (user:pass)")]
    pub auth: Option<String>,
    #[arg(long, help = "Bearer token")]
    pub bearer: Option<String>,
    #[arg(long, help = "Cookie header value")]
    pub cookie: Option<String>,
    #[arg(
        long,
        help = "API key header (format: name:value or just value for X-API-Key)"
    )]
    pub api_key: Option<String>,
    #[arg(long, help = "Custom User-Agent header")]
    pub user_agent: Option<String>,
    #[arg(
        long,
        help = "Simulate realistic user behavior with randomized timing/headers for regression testing"
    )]
    pub stealth: bool,
    #[arg(long, help = "Rate limit (requests per second)")]
    pub rate_limit: Option<u32>,
    #[arg(long, help = "Random delay between requests (ms range, e.g., 100-500)")]
    pub jitter: Option<String>,
    #[arg(
        long,
        help = "Path to auth context YAML file (multi-user/multi-role testing)"
    )]
    pub auth_context: Option<String>,
    #[arg(
        long,
        help = "Auth role name from the auth context file (required when --auth-context is set)"
    )]
    pub auth_role: Option<String>,
}

impl From<CommonHttpArgsCli> for CommonHttpArgs {
    fn from(cli: CommonHttpArgsCli) -> Self {
        CommonHttpArgs {
            insecure: cli.insecure,
            proxy: cli.proxy,
            proxy_auth: cli.proxy_auth,
            auth: cli.auth,
            bearer: cli.bearer,
            cookie: cli.cookie,
            api_key: cli.api_key,
            user_agent: cli.user_agent,
            stealth: cli.stealth,
            rate_limit: cli.rate_limit,
            jitter: cli.jitter,
            auth_context: cli.auth_context,
            auth_role: cli.auth_role,
        }
    }
}

impl From<CommonHttpArgs> for CommonHttpArgsCli {
    fn from(engine: CommonHttpArgs) -> Self {
        CommonHttpArgsCli {
            insecure: engine.insecure,
            proxy: engine.proxy,
            proxy_auth: engine.proxy_auth,
            auth: engine.auth,
            bearer: engine.bearer,
            cookie: engine.cookie,
            api_key: engine.api_key,
            user_agent: engine.user_agent,
            stealth: engine.stealth,
            rate_limit: engine.rate_limit,
            jitter: engine.jitter,
            auth_context: engine.auth_context,
            auth_role: engine.auth_role,
        }
    }
}

#[cfg(feature = "grpc-api")]
#[derive(clap::Args, Clone)]
pub struct GrpcServerArgs {
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,
    #[arg(long, default_value = "50051")]
    pub port: u16,
    #[arg(long, help = "API key for authentication")]
    pub api_key: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::ProbeRisk;
    use clap::CommandFactory;

    /// Regression: `McpServe` and `Agent` each declared an `alias` equal to
    /// the name clap already derives from the variant name. clap's
    /// duplicate-name assert is `#[cfg(debug_assertions)]` and runs inside
    /// `_build_self`, i.e. only once a command is actually *parsed* — so
    /// tree-reflection tests (`Cli::command()`) cannot see it, and the whole
    /// binary panicked on every invocation in debug builds.
    ///
    /// This structural check is profile-independent: it still holds in
    /// release builds, where the assert is compiled out.
    #[test]
    fn no_subcommand_declares_alias_equal_to_own_name() {
        for sub in Cli::command().get_subcommands() {
            let name = sub.get_name();
            for alias in sub.get_all_aliases() {
                assert_ne!(
                    name, alias,
                    "subcommand `{name}` declares an alias identical to its own name; \
                     clap derives that name from the variant, so the duplicate panics \
                     every parse in debug builds"
                );
            }
        }
    }

    /// Parses real argv. This is the only kind of test that exercises
    /// clap's `_build_self` asserts, so keep at least one: without it the
    /// class of bug above is invisible to `make test` (`--lib`).
    #[test]
    fn cli_tree_builds_and_parses_without_panicking() {
        // `Cli` is not `Debug`, so use `err()` rather than `expect_err()`,
        // which would require a `Debug` bound on the success type.
        let outcome = Cli::try_parse_from(["eggsec", "--help"]).err();
        let err = outcome.expect("--help must produce a DisplayHelp error");
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::DisplayHelp,
            "expected a clean --help parse, got: {err}"
        );
    }

    /// Global `--yes`/`-y` must reach every subcommand, including the ones
    /// that previously declared a dead local `--yes` (auth-test, stress,
    /// remote, exec) whose help text promised "Skip confirmation prompt".
    #[test]
    fn global_yes_flag_is_reachable_on_a_subcommand() {
        #[cfg(feature = "wireless")]
        {
            let parsed =
                Cli::try_parse_from(["eggsec", "wireless", "en0", "scan", "--json", "--dry-run"])
                    .expect("wireless scan subcommand should accept --json");
            match parsed.command {
                Commands::Wireless(crate::cli::WirelessArgs {
                    command: Some(crate::cli::WirelessSubcommand::Scan(scan)),
                    ..
                }) => {
                    assert!(scan.json);
                    assert!(scan.dry_run);
                }
                other => panic!("unexpected wireless parse: {other:?}"),
            }
        }

        let parsed = Cli::try_parse_from(["eggsec", "scan-ports", "127.0.0.1", "-y"])
            .expect("-y must reach the scan-ports subcommand via the global arg");
        assert!(
            parsed.yes,
            "global --yes must be set from a subcommand position"
        );
    }

    /// `eggsec storage` used to hardcode `StorageConfig::default()` in all
    /// four handlers, so it could only ever reach localhost:5432. Every
    /// subcommand must accept and actually apply a connection.
    #[test]
    fn storage_subcommands_accept_a_connection() {
        for sub in ["query", "export", "stats", "init"] {
            let parsed = Cli::try_parse_from([
                "eggsec",
                "storage",
                sub,
                "--host",
                "db.internal",
                "--port",
                "6543",
                "--database",
                "eggsec_test",
                "--username",
                "scanner",
            ])
            .unwrap_or_else(|e| panic!("storage {sub} must accept connection flags: {e}"));

            let args = match parsed.command {
                Some(Commands::Storage(a)) => a,
                Some(other) => {
                    panic!("expected Storage, got {}", other.command_id())
                }
                None => panic!("expected Storage, got none"),
            };
            let conn = match args.command {
                crate::cli::storage::StorageCommand::Query(a) => a.conn,
                crate::cli::storage::StorageCommand::Export(a) => a.conn,
                crate::cli::storage::StorageCommand::Stats(a) => a.conn,
                crate::cli::storage::StorageCommand::Init(a) => a.conn,
            };
            assert_eq!(conn.host, "db.internal", "subcommand {sub}");
            assert_eq!(conn.port, 6543, "subcommand {sub}");
            assert_eq!(conn.database, "eggsec_test", "subcommand {sub}");
            assert_eq!(conn.username, "scanner", "subcommand {sub}");

            let config = conn.resolve();
            assert_eq!(config.host, "db.internal", "subcommand {sub}");
            assert_eq!(config.port, 6543, "subcommand {sub}");
            assert_eq!(config.database, "eggsec_test", "subcommand {sub}");
            assert_eq!(config.username, "scanner", "subcommand {sub}");
        }
    }

    /// The password is supplied by environment-variable *name*, never a flag
    /// value, and the resolved config must not print it.
    #[test]
    fn storage_password_comes_from_env_and_is_redacted() {
        let var = "EGGSEC_TEST_STORAGE_PASSWORD_ROUNDTRIP";
        // A variable name, not a secret, is what travels.
        let parsed = Cli::try_parse_from(["eggsec", "storage", "stats", "--password-env", var])
            .expect("--password-env must parse");
        let Some(Commands::Storage(args)) = parsed.command else {
            panic!("expected Storage");
        };
        let crate::cli::storage::StorageCommand::Stats(mut a) = args.command else {
            panic!("expected Stats");
        };
        assert_eq!(a.conn.password_env, var);

        // Unique per test so a concurrent run cannot race this variable.
        let unique = format!("{var}_{}", std::process::id());
        a.conn.password_env = unique.clone();
        std::env::set_var(&unique, "hunter2");
        let config = a.conn.resolve();
        std::env::remove_var(&unique);

        assert_eq!(config.password.expose_secret(), "hunter2");
        let debug = format!("{config:?}");
        assert!(
            !debug.contains("hunter2"),
            "Debug must not leak the password: {debug}"
        );
        assert!(debug.contains("[REDACTED]"), "got: {debug}");
    }

    /// `scan-ports --udp` must exist in the real Clap tree and be a sibling of
    /// `--scan-type`, not one of its values.
    #[test]
    fn scan_ports_udp_flag_parses_independently_of_scan_type() {
        let tcp = Cli::try_parse_from(["eggsec", "scan-ports", "127.0.0.1"])
            .expect("bare scan-ports must parse");
        let Some(Commands::ScanPorts(tcp_args)) = tcp.command else {
            panic!("expected ScanPorts");
        };
        assert!(!tcp_args.udp, "--udp must default to off");
        assert!(tcp_args.scan_type.is_none());

        let udp = Cli::try_parse_from(["eggsec", "scan-ports", "127.0.0.1", "--udp"])
            .expect("--udp must parse");
        let Some(Commands::ScanPorts(udp_args)) = udp.command else {
            panic!("expected ScanPorts");
        };
        assert!(udp_args.udp);
        assert!(
            udp_args.scan_type.is_none(),
            "--udp must not imply a TCP scan type"
        );

        // Both together parse; the engine decides precedence, not Clap.
        let both = Cli::try_parse_from([
            "eggsec",
            "scan-ports",
            "127.0.0.1",
            "--udp",
            "--scan-type",
            "syn",
        ])
        .expect("--udp with --scan-type must parse");
        let Some(Commands::ScanPorts(both_args)) = both.command else {
            panic!("expected ScanPorts");
        };
        assert!(both_args.udp);
        assert_eq!(both_args.scan_type.as_deref(), Some("syn"));
    }

    #[test]
    fn quick_profile_allows_safe_active() {
        assert_eq!(ScanProfile::Quick.max_risk_budget(), ProbeRisk::SafeActive);
    }

    #[test]
    fn stealth_profile_allows_passive_only() {
        assert_eq!(ScanProfile::Stealth.max_risk_budget(), ProbeRisk::Passive);
    }

    #[test]
    fn full_profile_allows_stress() {
        assert_eq!(ScanProfile::Full.max_risk_budget(), ProbeRisk::Stress);
    }

    #[test]
    fn defense_lab_allows_intrusive() {
        assert_eq!(
            ScanProfile::DefenseLab.max_risk_budget(),
            ProbeRisk::Intrusive
        );
    }

    #[test]
    fn risk_budget_ordering() {
        assert!(
            ProbeRisk::Passive.risk_level() < ScanProfile::Quick.max_risk_budget().risk_level()
        );
        assert!(
            ScanProfile::Stealth.max_risk_budget().risk_level()
                < ScanProfile::Quick.max_risk_budget().risk_level()
        );
    }

    #[test]
    fn defense_lab_profile_operation_mode() {
        assert_eq!(
            ScanProfile::DefenseLab.operation_mode(),
            crate::config::OperationMode::DefenseLab
        );
    }

    #[test]
    fn standard_profile_operation_mode() {
        assert_eq!(
            ScanProfile::Quick.operation_mode(),
            crate::config::OperationMode::StandardAssessment
        );
    }

    #[test]
    fn defense_lab_intended_uses() {
        let uses = ScanProfile::DefenseLab.intended_uses();
        assert!(uses.contains(&crate::config::IntendedUse::WafRegression));
        assert!(uses.contains(&crate::config::IntendedUse::SynvoidRegression));
    }
}

// --- Daemon client CLI types ---

#[derive(clap::Args)]
pub struct DaemonArgs {
    #[command(subcommand)]
    pub subcommand: DaemonSubcommand,
}

#[derive(Subcommand)]
pub enum DaemonSubcommand {
    /// Start the eggsec daemon process
    Start {
        /// Unix socket path for the daemon
        #[arg(long, value_name = "PATH")]
        socket: Option<String>,
    },
    /// Check daemon health and status
    Status {
        /// Unix socket path to connect to
        #[arg(long, value_name = "PATH")]
        socket: Option<String>,
    },
    /// Stop the daemon process (reports status; use SIGTERM for actual stop)
    Stop {
        /// Unix socket path to connect to
        #[arg(long, value_name = "PATH")]
        socket: Option<String>,
    },
    /// List all sessions persisted in the daemon store
    History {
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Show persisted snapshot for a session
    Show {
        /// Session ID to inspect
        #[arg(value_name = "SESSION_ID")]
        session_id: String,
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(clap::Args)]
pub struct SessionArgs {
    #[command(subcommand)]
    pub subcommand: SessionSubcommand,
}

#[derive(Subcommand)]
pub enum SessionSubcommand {
    /// List all active daemon sessions
    List,
    /// Create a new daemon session
    Create {
        /// Execution surface for the session
        #[arg(
            long,
            value_name = "SURFACE",
            default_value = "cli-manual",
            help = "Execution surface: cli-manual, cli-manual-strict, ci, mcp-server, rest-api, grpc-api, security-agent"
        )]
        surface: Option<String>,
    },
    /// Show session snapshot (tasks, status, scope)
    Snapshot {
        /// Session ID to inspect
        #[arg(value_name = "SESSION_ID")]
        session_id: String,
    },
}

#[derive(clap::Args)]
pub struct TaskArgs {
    #[command(subcommand)]
    pub subcommand: TaskSubcommand,
}

#[derive(Subcommand)]
pub enum TaskSubcommand {
    /// Submit a task to a daemon session
    Submit {
        /// Session ID to submit the task to
        #[arg(value_name = "SESSION_ID")]
        session_id: String,
        /// Task kind (port-scan, endpoint-scan, fingerprint, fuzz, waf, recon, load-test, pipeline, auth-test, hunt)
        #[arg(short = 'k', long, value_name = "KIND")]
        kind: String,
        /// Target for the task
        #[arg(short = 't', long, value_name = "TARGET")]
        target: String,
    },
    /// Cancel a running task
    Cancel {
        /// Session ID
        #[arg(value_name = "SESSION_ID")]
        session_id: String,
        /// Task ID to cancel
        #[arg(value_name = "TASK_ID")]
        task_id: String,
    },
    /// Fetch a task's current status and completed outcome
    ///
    /// Durable result retrieval: reads live runtime state first and falls
    /// back to the persisted snapshot, so completed results stay available
    /// after reconnect or daemon restart without replaying events.
    Result {
        /// Session ID
        #[arg(value_name = "SESSION_ID")]
        session_id: String,
        /// Task ID to inspect
        #[arg(value_name = "TASK_ID")]
        task_id: String,
    },
    /// Watch task events in real-time
    Watch {
        /// Session ID to watch events for
        #[arg(value_name = "SESSION_ID")]
        session_id: String,
    },
}
