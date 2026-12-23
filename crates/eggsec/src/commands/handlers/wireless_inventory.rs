use crate::commands::handlers::CommandContext;
use anyhow::Result;

pub async fn handle_wireless_inventory(
    ctx: &CommandContext,
    json: bool,
    output: Option<String>,
) -> Result<()> {
    let descriptor = ctx
        .describe_from_registry("wireless-inventory", None)
        .expect("wireless-inventory should have registry metadata");
    ctx.evaluate_and_enforce_operation(descriptor)?;

    let result = crate::wireless::collect_wireless_inventory().await?;
    let emit_json = json || ctx.json;

    if emit_json {
        let json = serde_json::to_string_pretty(&result)?;
        if let Some(path) = output {
            tokio::fs::write(&path, &json).await?;
            eprintln!("Results written to {path}");
        } else {
            println!("{json}");
        }
    } else {
        println!(
            "Wireless inventory ({}) — {} adapter(s)",
            result.platform,
            result.adapters.len()
        );
        for a in &result.adapters {
            let mac = a.mac_address.as_deref().unwrap_or("-");
            println!("  {}  {}  {}", a.name, a.state, mac);
        }
    }
    Ok(())
}
