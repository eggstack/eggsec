use crate::commands::handlers::CommandContext;
use anyhow::Result;

fn map_depth(depth: crate::cli::lan::LanDiscoverDepthArg) -> crate::wireless::LanDiscoverDepth {
    match depth {
        crate::cli::lan::LanDiscoverDepthArg::Quick => crate::wireless::LanDiscoverDepth::Quick,
        crate::cli::lan::LanDiscoverDepthArg::Enriched => {
            crate::wireless::LanDiscoverDepth::Enriched
        }
    }
}

async fn write_json_output<T: serde::Serialize>(
    ctx: &CommandContext,
    json_flag: bool,
    output: Option<String>,
    value: &T,
) -> Result<()> {
    if json_flag || ctx.json {
        let json = serde_json::to_string_pretty(value)?;
        if let Some(path) = output {
            tokio::fs::write(&path, &json).await?;
            eprintln!("Results written to {path}");
        } else {
            println!("{json}");
        }
    }
    Ok(())
}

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
        depth: map_depth(args.depth),
    };
    let result = crate::wireless::discover_lan_devices(opts).await?;

    if args.json || ctx.json {
        write_json_output(ctx, true, args.output, &result).await?;
    } else {
        println!(
            "LAN discovery ({} / {:?}): {} device(s)",
            result.source,
            result.depth,
            result.devices.len()
        );
        for d in &result.devices {
            let mac = d.mac_address.as_deref().unwrap_or("-");
            let iface = d.interface.as_deref().unwrap_or("-");
            let label = d
                .friendly_name
                .as_deref()
                .or(d.hostname.as_deref())
                .unwrap_or("-");
            println!(
                "  {}  {}  {}  kind={}  ({}, {})",
                d.ip_address,
                mac,
                label,
                d.device_kind.as_str(),
                d.state,
                iface
            );
        }
    }
    Ok(())
}

pub async fn handle_dhcp_rogue_check(
    ctx: &CommandContext,
    args: crate::cli::lan::DhcpRogueCheckArgs,
) -> Result<()> {
    let descriptor = ctx
        .describe_from_registry("dhcp-rogue-check", None)
        .expect("dhcp-rogue-check should have registry metadata");
    ctx.evaluate_and_enforce_operation(descriptor)?;
    let result = crate::wireless::run_dhcp_rogue_check(crate::wireless::HygieneCheckOptions {
        interface: args.interface,
        dry_run: args.dry_run,
    })
    .await?;
    if args.json || ctx.json {
        write_json_output(ctx, true, args.output, &result).await?;
    } else {
        println!(
            "DHCP rogue check: {} offer(s), {} finding(s)",
            result.offers.len(),
            result.findings.len()
        );
        for f in &result.findings {
            println!(
                "  [{}] {} — {}",
                f.severity.as_str(),
                f.title,
                f.description
            );
        }
    }
    Ok(())
}

pub async fn handle_dns_trust_check(
    ctx: &CommandContext,
    args: crate::cli::lan::DnsTrustCheckArgs,
) -> Result<()> {
    let descriptor = ctx
        .describe_from_registry("dns-trust-check", None)
        .expect("dns-trust-check should have registry metadata");
    ctx.evaluate_and_enforce_operation(descriptor)?;
    let result = crate::wireless::run_dns_trust_check(crate::wireless::HygieneCheckOptions {
        interface: None,
        dry_run: args.dry_run,
    })
    .await?;
    if args.json || ctx.json {
        write_json_output(ctx, true, args.output, &result).await?;
    } else {
        println!(
            "DNS trust check: {} finding(s) (system A={:?}, reference A={:?})",
            result.findings.len(),
            result.system_resolver_answer,
            result.reference_resolver_answer
        );
        for f in &result.findings {
            println!(
                "  [{}] {} — {}",
                f.severity.as_str(),
                f.title,
                f.description
            );
        }
    }
    Ok(())
}

pub async fn handle_lan_scan(
    ctx: &CommandContext,
    args: crate::cli::lan::LanScanArgs,
) -> Result<()> {
    let descriptor = ctx
        .describe_from_registry("lan-scan", None)
        .expect("lan-scan should have registry metadata");
    ctx.evaluate_and_enforce_operation(descriptor)?;
    let result = crate::wireless::run_lan_scan(
        crate::wireless::LanScanOptions {
            subnet: args.subnet,
            interface: args.interface,
            max_hosts: args.max_hosts,
            discovery_concurrency: args.discovery_concurrency,
            port_concurrency: args.port_concurrency,
            dry_run: args.dry_run,
        },
        Some(&ctx.scope),
    )
    .await?;
    if args.json || ctx.json {
        write_json_output(ctx, true, args.output, &result).await?;
    } else {
        println!(
            "LAN scan on {}: {} probed, {} live, {} host(s) with ports",
            result.subnet,
            result.hosts_probed,
            result.hosts_alive,
            result
                .hosts
                .iter()
                .filter(|h| !h.open_ports.is_empty())
                .count()
        );
        for h in &result.hosts {
            let mac = h.mac_address.as_deref().unwrap_or("-");
            println!(
                "  {} ({}) [{}] {} open port(s)",
                h.ip_address,
                mac,
                h.discovery,
                h.open_ports.len()
            );
            for p in &h.open_ports {
                println!(
                    "      {} {} {:?}",
                    p.port,
                    p.service,
                    p.product.as_deref().unwrap_or("-")
                );
            }
        }
    }
    Ok(())
}

pub async fn handle_lan_exposed_services(
    ctx: &CommandContext,
    args: crate::cli::lan::LanExposedServicesArgs,
) -> Result<()> {
    let descriptor = ctx
        .describe_from_registry("lan-exposed-services", None)
        .expect("lan-exposed-services should have registry metadata");
    ctx.evaluate_and_enforce_operation(descriptor)?;
    let result = crate::wireless::run_lan_exposed_services(
        crate::wireless::LanExposedServicesOptions {
            subnet: args.subnet,
            max_hosts: args.max_hosts,
            concurrency: args.concurrency,
            dry_run: args.dry_run,
        },
        Some(&ctx.scope),
    )
    .await?;
    if args.json || ctx.json {
        write_json_output(ctx, true, args.output, &result).await?;
    } else {
        println!(
            "LAN exposed services on {}: {} host(s) probed, {} finding(s)",
            result.subnet,
            result.hosts_probed,
            result.findings.len()
        );
        for f in &result.findings {
            println!(
                "  [{}] {}:{} {} — {:?}",
                f.severity.as_str(),
                f.host,
                f.port,
                f.service,
                f.banner
            );
        }
    }
    Ok(())
}
