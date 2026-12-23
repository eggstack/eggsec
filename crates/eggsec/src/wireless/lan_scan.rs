//! Active LAN inventory: ICMP/TCP host discovery plus scoped port/service sweep.

use super::lan::parse_proc_net_arp;
use super::lan_exposed_services::{
    default_lab_subnet, enumerate_hosts, filter_hosts_by_scope, probe_tcp_port, service_label,
    EXPOSED_SERVICE_PORTS,
};
use crate::config::Scope;
use crate::error::{EggsecError, Result};
use crate::scanner::fingerprint::fingerprint_services;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;

/// Discovery probe ports when ICMP is filtered (TCP connect, read-only).
const ALIVE_TCP_PORTS: &[u16] = &[80, 443, 22];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanHostService {
    pub port: u16,
    pub service: String,
    pub banner: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanHostScan {
    pub ip_address: String,
    pub mac_address: Option<String>,
    pub discovery: String,
    pub open_ports: Vec<LanHostService>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanScanResult {
    pub subnet: String,
    pub source: String,
    pub hosts_probed: u32,
    pub hosts_alive: u32,
    pub hosts: Vec<LanHostScan>,
    pub duration_secs: u64,
}

#[derive(Debug, Clone, Default)]
pub struct LanScanOptions {
    pub subnet: Option<String>,
    pub interface: Option<String>,
    pub max_hosts: u32,
    pub discovery_concurrency: usize,
    pub port_concurrency: usize,
    pub dry_run: bool,
}

pub fn fixture_lan_scan_result() -> LanScanResult {
    LanScanResult {
        subnet: "192.168.1.0/24".to_string(),
        source: "fixture-lan-scan".to_string(),
        hosts_probed: 4,
        hosts_alive: 2,
        hosts: vec![
            LanHostScan {
                ip_address: "192.168.1.1".to_string(),
                mac_address: Some("aa:bb:cc:dd:ee:01".to_string()),
                discovery: "icmp".to_string(),
                open_ports: vec![
                    LanHostService {
                        port: 22,
                        service: "ssh".to_string(),
                        banner: Some("SSH-2.0-router".to_string()),
                        product: Some("ssh".to_string()),
                        version: None,
                    },
                    LanHostService {
                        port: 80,
                        service: "http-proxy".to_string(),
                        banner: Some("HTTP/1.1 200 OK".to_string()),
                        product: Some("http".to_string()),
                        version: None,
                    },
                ],
            },
            LanHostScan {
                ip_address: "192.168.1.50".to_string(),
                mac_address: Some("aa:bb:cc:dd:ee:50".to_string()),
                discovery: "tcp".to_string(),
                open_ports: vec![LanHostService {
                    port: 6379,
                    service: "redis".to_string(),
                    banner: Some("+PONG".to_string()),
                    product: Some("redis".to_string()),
                    version: None,
                }],
            },
        ],
        duration_secs: 2,
    }
}

async fn resolve_subnet(opts: &LanScanOptions) -> Result<String> {
    if let Some(s) = &opts.subnet {
        return Ok(s.clone());
    }
    if cfg!(target_os = "linux") {
        let table = tokio::fs::read_to_string("/proc/net/route")
            .await
            .unwrap_or_default();
        if let Some(cidr) = super::lan_exposed_services::parse_default_route_subnet(&table) {
            return Ok(cidr);
        }
    }
    Ok(default_lab_subnet())
}

async fn icmp_ping(host: &str) -> bool {
    use tokio::process::Command;
    #[cfg(target_os = "linux")]
    let mut cmd = {
        let mut c = Command::new("ping");
        c.args(["-c", "1", "-W", "1", "-n", host]);
        c
    };
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = Command::new("ping");
        c.args(["-c", "1", "-t", "1", host]);
        c
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let mut cmd = Command::new("ping");

    match cmd.output().await {
        Ok(o) => o.status.success(),
        Err(e) => {
            tracing::debug!("ping to {host} failed to start: {e}");
            false
        }
    }
}

async fn tcp_alive_probe(host: &str) -> bool {
    for port in ALIVE_TCP_PORTS {
        if probe_tcp_port(host, *port).await.is_some() {
            return true;
        }
    }
    false
}

async fn discover_host_alive(
    host: String,
    sem: std::sync::Arc<tokio::sync::Semaphore>,
) -> Option<(String, String)> {
    let _permit = sem.acquire_owned().await.ok()?;
    if icmp_ping(&host).await {
        return Some((host, "icmp".to_string()));
    }
    if tcp_alive_probe(&host).await {
        return Some((host, "tcp".to_string()));
    }
    None
}

fn mac_table_for_interface(interface: Option<&str>) -> HashMap<String, String> {
    let devices = parse_proc_net_arp(interface);
    devices
        .into_iter()
        .filter_map(|d| d.mac_address.map(|m| (d.ip_address, m)))
        .collect()
}

async fn scan_host_ports(
    host: String,
    discovery: String,
    mac: Option<String>,
    port_concurrency: usize,
) -> LanHostScan {
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(port_concurrency.max(1)));
    let mut open_ports = Vec::new();
    let mut tasks = Vec::new();
    for port in EXPOSED_SERVICE_PORTS {
        let host = host.clone();
        let permit = match sem.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => continue,
        };
        tasks.push(tokio::spawn(async move {
            let _permit = permit;
            let banner = probe_tcp_port(&host, *port).await?;
            Some((*port, banner))
        }));
    }
    for task in tasks {
        if let Ok(Some((port, banner))) = task.await {
            open_ports.push(LanHostService {
                port,
                service: service_label(port).to_string(),
                banner: Some(banner.clone()),
                product: None,
                version: None,
            });
        }
    }
    open_ports.sort_by_key(|p| p.port);

    if !open_ports.is_empty() {
        let ports: Vec<u16> = open_ports.iter().map(|p| p.port).collect();
        if let Ok(fp) = fingerprint_services(
            &host,
            ports.clone(),
            Duration::from_millis(800),
            true,
            port_concurrency,
            None,
            None,
        )
        .await
        {
            for svc in &mut open_ports {
                if let Some(entry) = fp.results.iter().find(|r| r.port == svc.port) {
                    svc.product = entry.product.clone();
                    svc.version = entry.version.clone();
                    svc.service = entry.service.clone();
                    if svc.banner.is_none() || svc.banner.as_deref() == Some("open") {
                        svc.banner = entry.banner.clone();
                    }
                }
            }
        }
    }

    LanHostScan {
        ip_address: host,
        mac_address: mac,
        discovery,
        open_ports,
    }
}

pub async fn run_lan_scan(opts: LanScanOptions, scope: Option<&Scope>) -> Result<LanScanResult> {
    let start = std::time::Instant::now();
    if opts.dry_run {
        return Ok(LanScanResult {
            subnet: opts.subnet.unwrap_or_else(default_lab_subnet),
            source: "dry-run".to_string(),
            hosts_probed: 0,
            hosts_alive: 0,
            hosts: Vec::new(),
            duration_secs: 0,
        });
    }
    if crate::fixture_gate::lan_scan_fixture_active() {
        return Ok(fixture_lan_scan_result());
    }

    if !cfg!(any(target_os = "linux", target_os = "macos")) {
        return Err(EggsecError::Config(
            "LAN scan is supported only on Linux and macOS".to_string(),
        ));
    }

    let subnet = resolve_subnet(&opts).await?;
    let max_hosts = opts.max_hosts.max(1).min(64);
    let discovery_concurrency = opts.discovery_concurrency.max(1).min(64);
    let port_concurrency = opts.port_concurrency.max(1).min(32);

    let mut hosts = enumerate_hosts(&subnet, max_hosts)?;
    if let Some(scope) = scope {
        hosts = filter_hosts_by_scope(&hosts, scope);
    }
    let hosts_probed = hosts.len() as u32;
    let macs = mac_table_for_interface(opts.interface.as_deref());

    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(discovery_concurrency));
    let mut alive = Vec::new();
    let mut discovery_tasks = Vec::new();
    for host in hosts {
        let sem = sem.clone();
        discovery_tasks.push(tokio::spawn(
            async move { discover_host_alive(host, sem).await },
        ));
    }
    for task in discovery_tasks {
        if let Ok(Some(pair)) = task.await {
            alive.push(pair);
        }
    }

    let hosts_alive = alive.len() as u32;
    let mut hosts_out = Vec::new();
    for (ip, discovery) in alive {
        let mac = macs.get(&ip).cloned();
        hosts_out.push(scan_host_ports(ip, discovery, mac, port_concurrency).await);
    }
    hosts_out.sort_by(|a, b| a.ip_address.cmp(&b.ip_address));

    Ok(LanScanResult {
        subnet,
        source: "icmp-tcp-discovery+exposed-ports+fingerprint".to_string(),
        hosts_probed,
        hosts_alive,
        hosts: hosts_out,
        duration_secs: start.elapsed().as_secs(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_has_hosts() {
        let f = fixture_lan_scan_result();
        assert_eq!(f.hosts_alive, 2);
        assert!(f.hosts.iter().any(|h| h.ip_address == "192.168.1.50"));
    }
}
