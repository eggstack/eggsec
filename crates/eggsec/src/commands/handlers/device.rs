use super::CommandContext;
use crate::cli::DeviceProbeArgs;
use anyhow::Result;

/// `eggsec device probe` — thin alias for the quick pipeline profile.
pub async fn handle_device_probe(ctx: &CommandContext, args: DeviceProbeArgs) -> Result<()> {
    let mut scan = crate::cli::ScanArgs::quick_device_probe(args.target);
    scan.json = args.json;
    scan.output = args.output;
    super::scan::handle_scan(ctx, scan).await
}
