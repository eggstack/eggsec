use crate::commands::handlers::CommandContext;
use anyhow::Result;

pub async fn handle_lan_discover(
    ctx: &CommandContext,
    args: crate::cli::lan::LanDiscoverArgs,
) -> Result<()> {
    let descriptor = ctx
        .describe_from_registry("lan-discover", None)
        .expect("lan-discover should have registry metadata");
    ctx.evaluate_and_enforce_operation(descriptor)?;

    let opts = crate::wireless::LanDiscoverOptions {
        interface: args.interface,
        dry_run: args.dry_run,
    };
    let result = crate::wireless::discover_lan_devices(opts).await?;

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
            "LAN discovery ({}): {} device(s)",
            result.source,
            result.devices.len()
        );
        for d in &result.devices {
            let mac = d.mac_address.as_deref().unwrap_or("-");
            let iface = d.interface.as_deref().unwrap_or("-");
            println!("  {}  {}  ({}, {})", d.ip_address, mac, d.state, iface);
        }
    }
    Ok(())
}
