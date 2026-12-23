/// Device-oriented scans built from existing pipeline / scanner operations.
#[derive(clap::Subcommand, Clone)]
pub enum DeviceCommand {
    /// Port scan + service fingerprint (same as `scan --profile quick`)
    #[command(name = "probe", visible_alias = "scan")]
    Probe(DeviceProbeArgs),
}

#[derive(clap::Args, Clone)]
pub struct DeviceProbeArgs {
    #[arg(help = "Authorized target host or IP")]
    pub target: String,
    #[arg(long, help = "Output results as JSON")]
    pub json: bool,
    #[arg(long, short = 'o', help = "Write report to file")]
    pub output: Option<String>,
}
