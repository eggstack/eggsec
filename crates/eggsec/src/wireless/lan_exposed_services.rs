//! Scoped read-only sweep of common risky LAN services (no brute force).

use crate::config::Scope;
use crate::error::{EggsecError, Result};
use crate::policy_bridge::resolver::ScopeResolution;
use crate::types::Severity;
use serde::{Deserialize, Serialize};

/// Fixed read-only port set (12 services).
pub const EXPOSED_SERVICE_PORTS: &[u16] = &[
    21, 22, 23, 445, 3306, 3389, 5432, 5900, 6379, 8080, 9200, 27017,
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExposedServiceFinding {
    pub category: String,
    pub severity: Severity,
    pub host: String,
    pub port: u16,
    pub service: String,
    pub banner: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanExposedServicesResult {
    pub subnet: String,
    pub hosts_probed: u32,
    pub findings: Vec<ExposedServiceFinding>,
    pub duration_secs: u64,
}

#[derive(Debug, Clone, Default)]
pub struct LanExposedServicesOptions {
    pub subnet: Option<String>,
    pub max_hosts: u32,
    pub concurrency: usize,
    pub dry_run: bool,
}

pub fn default_lab_subnet() -> String {
    "192.168.1.0/24".to_string()
}

/// Parse `ip route` default line for IPv4 /24-ish CIDR (lab heuristic).
pub fn parse_default_route_subnet(route_table: &str) -> Option<String> {
    for line in route_table.lines() {
        if line.contains("default") {
            let parts: Vec<_> = line.split_whitespace().collect();
            if let Some(idx) = parts.iter().position(|p| *p == "src") {
                if let Some(src) = parts.get(idx + 1) {
                    let octets: Vec<_> = src.split('.').collect();
                    if octets.len() == 4 {
                        return Some(format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2]));
                    }
                }
            }
        }
    }
    None
}

pub(crate) fn enumerate_hosts(cidr: &str, max_hosts: u32) -> Result<Vec<String>> {
    let (base, prefix) = cidr
        .split_once('/')
        .ok_or_else(|| EggsecError::Config(format!("invalid CIDR: {cidr}")))?;
    if prefix != "24" {
        return Err(EggsecError::Config(
            "lan-exposed-services currently supports /24 only".to_string(),
        ));
    }
    let octets: Vec<_> = base.split('.').collect();
    if octets.len() != 4 {
        return Err(EggsecError::Config(format!("invalid CIDR base: {base}")));
    }
    let prefix3 = format!("{}.{}.{}.", octets[0], octets[1], octets[2]);
    let mut hosts = Vec::new();
    for host in 1..=254u8 {
        if hosts.len() as u32 >= max_hosts {
            break;
        }
        hosts.push(format!("{prefix3}{host}"));
    }
    Ok(hosts)
}

pub fn filter_hosts_by_scope(hosts: &[String], scope: &Scope) -> Vec<String> {
    hosts
        .iter()
        .filter(|h| scope.is_target_allowed(h).unwrap_or(false))
        .cloned()
        .collect()
}

pub(crate) fn service_label(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        445 => "smb",
        3306 => "mysql",
        3389 => "rdp",
        5432 => "postgres",
        5900 => "vnc",
        6379 => "redis",
        8080 => "http-proxy",
        9200 => "elasticsearch",
        27017 => "mongodb",
        _ => "unknown",
    }
}

pub(crate) async fn probe_tcp_port(host: &str, port: u16) -> Option<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    let addr = format!("{host}:{port}");
    let mut stream = match tokio::time::timeout(
        std::time::Duration::from_millis(800),
        TcpStream::connect(&addr),
    )
    .await
    {
        Ok(Ok(s)) => s,
        _ => return None,
    };
    let banner = match port {
        6379 => {
            stream.write_all(b"PING\r\n").await.ok()?;
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).await.ok()?;
            Some(String::from_utf8_lossy(&buf[..n]).trim().to_string())
        }
        8080 | 9200 => {
            stream
                .write_all(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
                .await
                .ok()?;
            let mut buf = [0u8; 128];
            let n = stream.read(&mut buf).await.ok()?;
            Some(
                String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()?
                    .to_string(),
            )
        }
        _ => Some("open".to_string()),
    };
    banner
}

pub fn fixture_exposed_findings() -> LanExposedServicesResult {
    LanExposedServicesResult {
        subnet: "192.168.1.0/24".to_string(),
        hosts_probed: 3,
        findings: vec![
            ExposedServiceFinding {
                category: "lan-exposed".to_string(),
                severity: Severity::High,
                host: "192.168.1.50".to_string(),
                port: 6379,
                service: "redis".to_string(),
                banner: Some("+PONG".to_string()),
            },
            ExposedServiceFinding {
                category: "lan-exposed".to_string(),
                severity: Severity::Medium,
                host: "192.168.1.12".to_string(),
                port: 445,
                service: "smb".to_string(),
                banner: Some("open".to_string()),
            },
        ],
        duration_secs: 1,
    }
}

pub async fn run_lan_exposed_services(
    opts: LanExposedServicesOptions,
    scope: Option<&Scope>,
) -> Result<LanExposedServicesResult> {
    let start = std::time::Instant::now();
    if opts.dry_run {
        return Ok(LanExposedServicesResult {
            subnet: opts.subnet.unwrap_or_else(default_lab_subnet),
            hosts_probed: 0,
            findings: Vec::new(),
            duration_secs: 0,
        });
    }
    if crate::fixture_gate::lan_exposed_fixture_active() {
        return Ok(fixture_exposed_findings());
    }
    let subnet = if let Some(s) = opts.subnet {
        s
    } else if cfg!(target_os = "linux") {
        let table = tokio::fs::read_to_string("/proc/net/route")
            .await
            .unwrap_or_default();
        parse_default_route_subnet(&table).unwrap_or_else(default_lab_subnet)
    } else {
        default_lab_subnet()
    };
    let max_hosts = opts.max_hosts.max(1).min(64);
    let concurrency = opts.concurrency.max(1).min(32);
    let mut hosts = enumerate_hosts(&subnet, max_hosts)?;
    if let Some(scope) = scope {
        hosts = filter_hosts_by_scope(&hosts, scope);
    }
    let hosts_probed = hosts.len() as u32;
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(concurrency));
    let mut findings = Vec::new();
    let mut tasks = Vec::new();
    for host in hosts {
        for port in EXPOSED_SERVICE_PORTS {
            let permit = semaphore
                .clone()
                .acquire_owned()
                .await
                .map_err(|e| EggsecError::Network(format!("concurrency gate failed: {e}")))?;
            let host = host.clone();
            tasks.push(tokio::spawn(async move {
                let _permit = permit;
                let banner = probe_tcp_port(&host, *port).await;
                banner.map(|b| ExposedServiceFinding {
                    category: "lan-exposed".to_string(),
                    severity: if *port == 23 || *port == 6379 || *port == 9200 {
                        Severity::High
                    } else {
                        Severity::Medium
                    },
                    host,
                    port: *port,
                    service: service_label(*port).to_string(),
                    banner: Some(b),
                })
            }));
        }
    }
    for task in tasks {
        if let Ok(Some(f)) = task.await {
            findings.push(f);
        }
    }
    Ok(LanExposedServicesResult {
        subnet,
        hosts_probed,
        findings,
        duration_secs: start.elapsed().as_secs(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_fixture_subnet() {
        let sample =
            "Iface\tDestination\tGateway\tFlags\tRef\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
                      wlan0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n";
        // Without src column fallback to default
        let cidr = parse_default_route_subnet(
            "default via 192.168.1.1 dev wlan0 proto dhcp src 192.168.1.55",
        );
        assert_eq!(cidr.as_deref(), Some("192.168.1.0/24"));
        assert!(parse_default_route_subnet(sample).is_none());
    }

    #[test]
    fn enumerate_respects_cap() {
        let hosts = enumerate_hosts("10.0.0.0/24", 5).unwrap();
        assert_eq!(hosts.len(), 5);
        assert_eq!(hosts[0], "10.0.0.1");
    }
}
