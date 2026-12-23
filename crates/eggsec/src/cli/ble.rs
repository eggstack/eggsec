#[derive(clap::Subcommand, Clone)]
pub enum BleCommand {
    /// Passive BLE discovery (Linux bluetoothctl / macOS system_profiler)
    #[command(name = "scan")]
    Scan(BleScanArgs),
}

#[derive(clap::Args, Clone)]
pub struct BleScanArgs {
    #[arg(long, default_value_t = 10, help = "Scan duration in seconds")]
    pub duration: u64,
    #[arg(long, help = "Plan mode: no Bluetooth subprocesses")]
    pub dry_run: bool,
    #[arg(long, help = "Output results as JSON")]
    pub json: bool,
    #[arg(long, short = 'o', help = "Output to file")]
    pub output: Option<String>,
}
