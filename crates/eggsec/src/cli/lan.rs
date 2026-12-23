#[derive(clap::Subcommand, Clone)]
pub enum LanCommand {
    /// Read ARP/neighbor tables for on-LAN device inventory
    #[command(name = "discover")]
    Discover(LanDiscoverArgs),
}

#[derive(clap::Args, Clone)]
pub struct LanDiscoverArgs {
    #[arg(long, help = "Limit to a specific network interface (e.g. wlan0, en0)")]
    pub interface: Option<String>,
    #[arg(long, help = "Plan mode: no ARP/neighbor reads")]
    pub dry_run: bool,
    #[arg(
        long,
        value_enum,
        default_value = "quick",
        help = "Discovery depth: quick (ARP/neighbor) or enriched (+ mDNS/SSDP)"
    )]
    pub depth: LanDiscoverDepthArg,
    #[arg(long, help = "Output results as JSON")]
    pub json: bool,
    #[arg(long, short = 'o', help = "Output to file")]
    pub output: Option<String>,
}

#[derive(Clone, Copy, Default, clap::ValueEnum)]
pub enum LanDiscoverDepthArg {
    #[default]
    Quick,
    Enriched,
}

impl LanDiscoverDepthArg {
    pub fn to_runtime(self) -> eggsec_runtime::request::LanDiscoverDepth {
        match self {
            Self::Quick => eggsec_runtime::request::LanDiscoverDepth::Quick,
            Self::Enriched => eggsec_runtime::request::LanDiscoverDepth::Enriched,
        }
    }
}

#[derive(clap::Args, Clone)]
pub struct DhcpRogueCheckArgs {
    #[arg(long, help = "Network interface for DHCPDISCOVER")]
    pub interface: Option<String>,
    #[arg(long, help = "Plan mode only")]
    pub dry_run: bool,
    #[arg(long, help = "Output results as JSON")]
    pub json: bool,
    #[arg(long, short = 'o', help = "Output to file")]
    pub output: Option<String>,
}

#[derive(clap::Args, Clone)]
pub struct DnsTrustCheckArgs {
    #[arg(long, help = "Plan mode only")]
    pub dry_run: bool,
    #[arg(long, help = "Output results as JSON")]
    pub json: bool,
    #[arg(long, short = 'o', help = "Output to file")]
    pub output: Option<String>,
}

#[derive(clap::Args, Clone)]
pub struct LanScanArgs {
    #[arg(
        long,
        help = "Subnet CIDR to scan (/24 only, default: inferred from route)"
    )]
    pub subnet: Option<String>,
    #[arg(long, help = "Limit ARP MAC enrichment to this interface")]
    pub interface: Option<String>,
    #[arg(long, default_value_t = 32, help = "Maximum hosts to probe")]
    pub max_hosts: u32,
    #[arg(long, default_value_t = 16, help = "Concurrent host discovery probes")]
    pub discovery_concurrency: usize,
    #[arg(long, default_value_t = 8, help = "Concurrent port probes per host")]
    pub port_concurrency: usize,
    #[arg(long, help = "Plan mode only")]
    pub dry_run: bool,
    #[arg(long, help = "Output results as JSON")]
    pub json: bool,
    #[arg(long, short = 'o', help = "Output to file")]
    pub output: Option<String>,
}

#[derive(clap::Args, Clone)]
pub struct LanExposedServicesArgs {
    #[arg(
        long,
        help = "Subnet CIDR to sweep (/24 only, default: inferred from route)"
    )]
    pub subnet: Option<String>,
    #[arg(long, default_value_t = 32, help = "Maximum hosts to probe")]
    pub max_hosts: u32,
    #[arg(long, default_value_t = 8, help = "Concurrent probes")]
    pub concurrency: usize,
    #[arg(long, help = "Plan mode only")]
    pub dry_run: bool,
    #[arg(long, help = "Output results as JSON")]
    pub json: bool,
    #[arg(long, short = 'o', help = "Output to file")]
    pub output: Option<String>,
}
