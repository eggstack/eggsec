use crate::commands::handlers::CommandContext;
use anyhow::Result;

pub async fn handle_ble_scan(
    ctx: &CommandContext,
    args: crate::cli::ble::BleScanArgs,
) -> Result<()> {
    let descriptor = ctx
        .describe_from_registry("ble-scan", None)
        .expect("ble-scan should have registry metadata");
    ctx.evaluate_and_enforce_operation(descriptor)?;

    let opts = crate::wireless::BleScanOptions {
        duration_secs: args.duration,
        dry_run: args.dry_run,
    };
    let result = crate::wireless::scan_ble_devices(opts).await?;

    if args.json || ctx.json {
        let json = serde_json::to_string_pretty(&result)?;
        if let Some(path) = args.output {
            tokio::fs::write(&path, &json).await?;
            eprintln!("Results written to {path}");
        } else {
            println!("{json}");
        }
    } else {
        println!(
            "BLE scan ({}): {} device(s) in {}s",
            result.platform,
            result.devices.len(),
            result.scan_duration_secs
        );
        for d in &result.devices {
            let name = d.name.as_deref().unwrap_or("<unknown>");
            println!("  {}  {}", d.address, name);
        }
    }
    Ok(())
}
