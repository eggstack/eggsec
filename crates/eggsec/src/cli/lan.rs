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
    #[arg(long, help = "Output results as JSON")]
    pub json: bool,
    #[arg(long, short = 'o', help = "Output to file")]
    pub output: Option<String>,
}
