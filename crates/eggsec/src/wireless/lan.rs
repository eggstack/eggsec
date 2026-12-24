//! LAN neighbor / host inventory from local ARP and neighbor tables (authorized inventory).

use super::lan_enrichment::{self, LanDiscoverDepth};
use crate::error::{EggsecError, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LanDeviceKind {
    #[default]
    Unknown,
    Router,
    Computer,
    Phone,
    Tv,
    Nas,
    Printer,
    Camera,
    Iot,
}

impl LanDeviceKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Router => "router",
            Self::Computer => "computer",
            Self::Phone => "phone",
            Self::Tv => "tv",
            Self::Nas => "nas",
            Self::Printer => "printer",
            Self::Camera => "camera",
            Self::Iot => "iot",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanDevice {
    pub ip_address: String,
    pub mac_address: Option<String>,
    pub interface: Option<String>,
    pub state: String,
    pub hostname: Option<String>,
    #[serde(default)]
    pub device_kind: LanDeviceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub friendly_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub discovery_sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanDiscoverResult {
    pub source: String,
    pub interface: Option<String>,
    pub depth: LanDiscoverDepth,
    pub devices: Vec<LanDevice>,
    pub duration_secs: u64,
}

#[derive(Debug, Clone, Default)]
pub struct LanDiscoverOptions {
    pub interface: Option<String>,
    pub dry_run: bool,
    pub depth: LanDiscoverDepth,
}

pub async fn discover_lan_devices(opts: LanDiscoverOptions) -> Result<LanDiscoverResult> {
    let start = std::time::Instant::now();
    if opts.dry_run {
        return Ok(LanDiscoverResult {
            source: "dry-run".to_string(),
            interface: opts.interface.clone(),
            depth: opts.depth,
            devices: Vec::new(),
            duration_secs: 0,
        });
    }

    if cfg!(target_os = "linux") {
        discover_linux(opts, start).await
    } else if cfg!(target_os = "macos") {
        discover_macos(opts, start).await
    } else {
        Err(EggsecError::Config(
            "LAN discovery is supported only on Linux and macOS".to_string(),
        ))
    }
}

async fn discover_linux(
    opts: LanDiscoverOptions,
    start: std::time::Instant,
) -> Result<LanDiscoverResult> {
    use tokio::process::Command;

    if crate::fixture_gate::lan_hygiene_fixture_active() {
        let mut result = LanDiscoverResult {
            source: "fixture-lan-neighbors".to_string(),
            interface: opts.interface,
            depth: opts.depth,
            devices: fixture_lan_devices(),
            duration_secs: start.elapsed().as_secs(),
        };
        maybe_enrich(&mut result, opts.depth).await?;
        result.duration_secs = start.elapsed().as_secs();
        return Ok(result);
    }

    let mut devices = parse_proc_net_arp(opts.interface.as_deref());

    if devices.is_empty() {
        let output = Command::new("ip")
            .args(["neigh", "show"])
            .output()
            .await
            .map_err(|e| EggsecError::Network(format!("ip neigh failed: {e}")))?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        devices = parse_ip_neigh(&stdout, opts.interface.as_deref());
    }

    let mut result = LanDiscoverResult {
        source: "linux-arp-neighbor".to_string(),
        interface: opts.interface,
        depth: opts.depth,
        devices,
        duration_secs: start.elapsed().as_secs(),
    };
    maybe_enrich(&mut result, opts.depth).await?;
    result.duration_secs = start.elapsed().as_secs();
    Ok(result)
}

async fn discover_macos(
    opts: LanDiscoverOptions,
    start: std::time::Instant,
) -> Result<LanDiscoverResult> {
    use tokio::process::Command;

    let output = Command::new("arp")
        .arg("-a")
        .output()
        .await
        .map_err(|e| EggsecError::Network(format!("arp -a failed: {e}")))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let devices = parse_arp_a(&stdout, opts.interface.as_deref());

    let mut result = LanDiscoverResult {
        source: "macos-arp".to_string(),
        interface: opts.interface,
        depth: opts.depth,
        devices,
        duration_secs: start.elapsed().as_secs(),
    };
    maybe_enrich(&mut result, opts.depth).await?;
    result.duration_secs = start.elapsed().as_secs();
    Ok(result)
}

async fn maybe_enrich(result: &mut LanDiscoverResult, depth: LanDiscoverDepth) -> Result<()> {
    if depth != LanDiscoverDepth::Enriched {
        return Ok(());
    }
    let records = if crate::fixture_gate::lan_enrichment_fixture_active() {
        lan_enrichment::fixture_enriched_records()
    } else {
        lan_enrichment::enriched_pass_from_subprocess().await?
    };
    lan_enrichment::merge_enrichment(&mut result.devices, &records);
    if !records.is_empty() {
        result.source = format!("{}+mdns-ssdp", result.source);
    }
    Ok(())
}

pub fn parse_proc_net_arp(interface_filter: Option<&str>) -> Vec<LanDevice> {
    let Ok(content) = std::fs::read_to_string("/proc/net/arp") else {
        return Vec::new();
    };
    parse_proc_arp_table(&content, interface_filter)
}

pub fn parse_proc_arp_table(content: &str, interface_filter: Option<&str>) -> Vec<LanDevice> {
    let mut devices = Vec::new();
    for line in content.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }
        let ip = parts[0].to_string();
        let iface = parts[5].to_string();
        if let Some(filter) = interface_filter {
            if iface != filter {
                continue;
            }
        }
        let mac = parts[3];
        let mac_address = if mac == "00:00:00:00:00:00" {
            None
        } else {
            Some(mac.to_string())
        };
        let flags: u32 = parts[2].parse().unwrap_or(0);
        let state = if flags & 0x2 != 0 {
            "reachable"
        } else {
            "stale"
        }
        .to_string();
        devices.push(LanDevice {
            ip_address: ip,
            mac_address,
            interface: Some(iface),
            state,
            hostname: None,
            device_kind: LanDeviceKind::Unknown,
            friendly_name: None,
            discovery_sources: Vec::new(),
        });
    }
    devices
}

pub fn parse_ip_neigh(output: &str, interface_filter: Option<&str>) -> Vec<LanDevice> {
    let mut devices = Vec::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 5 {
            continue;
        }
        let ip = parts[0].to_string();
        let mac = parts[4];
        let iface = parts.last().map(|s| s.to_string());
        if let Some(filter) = interface_filter {
            if iface.as_ref().map(String::as_str) != Some(filter) {
                continue;
            }
        }
        let state = parts
            .iter()
            .find(|p| {
                matches!(
                    **p,
                    "REACHABLE" | "STALE" | "DELAY" | "PROBE" | "FAILED" | "PERMANENT"
                )
            })
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(|| "unknown".to_string());
        devices.push(LanDevice {
            ip_address: ip,
            mac_address: if mac == "FAILED" {
                None
            } else {
                Some(mac.to_string())
            },
            interface: iface,
            state,
            hostname: None,
            device_kind: LanDeviceKind::Unknown,
            friendly_name: None,
            discovery_sources: Vec::new(),
        });
    }
    devices
}

/// Canned neighbors aligned with `tests/fixtures/wireless/*` enrichment records.
fn fixture_lan_devices() -> Vec<LanDevice> {
    vec![
        LanDevice {
            ip_address: "192.168.1.1".to_string(),
            mac_address: Some("aa:bb:cc:dd:ee:ff".to_string()),
            interface: Some("wlan0".to_string()),
            state: "reachable".to_string(),
            hostname: Some("gateway".to_string()),
            device_kind: LanDeviceKind::Router,
            friendly_name: Some("gateway".to_string()),
            discovery_sources: vec!["fixture".to_string()],
        },
        LanDevice {
            ip_address: "192.168.1.10".to_string(),
            mac_address: Some("11:22:33:44:55:66".to_string()),
            interface: Some("wlan0".to_string()),
            state: "reachable".to_string(),
            hostname: None,
            device_kind: LanDeviceKind::Printer,
            friendly_name: None,
            discovery_sources: Vec::new(),
        },
        LanDevice {
            ip_address: "192.168.1.20".to_string(),
            mac_address: Some("aa:11:22:33:44:55".to_string()),
            interface: Some("wlan0".to_string()),
            state: "reachable".to_string(),
            hostname: None,
            device_kind: LanDeviceKind::Computer,
            friendly_name: Some("lab-workstation".to_string()),
            discovery_sources: vec!["fixture".to_string()],
        },
    ]
}

pub fn parse_arp_a(output: &str, _interface_filter: Option<&str>) -> Vec<LanDevice> {
    let mut devices = Vec::new();
    for line in output.lines() {
        // hostname (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]
        let Some(lparen) = line.find('(') else {
            continue;
        };
        let Some(rparen) = line[lparen + 1..].find(')') else {
            continue;
        };
        let hostname = line[..lparen].trim();
        let ip = &line[lparen + 1..lparen + 1 + rparen];
        let lower = line.to_lowercase();
        let mac = lower
            .split(" at ")
            .nth(1)
            .and_then(|s| s.split_whitespace().next());
        let iface = lower
            .split(" on ")
            .nth(1)
            .and_then(|s| s.split_whitespace().next());
        devices.push(LanDevice {
            ip_address: ip.to_string(),
            mac_address: mac.map(|m| m.to_string()),
            interface: iface.map(|s| s.to_string()),
            state: "arp".to_string(),
            hostname: if hostname.is_empty() {
                None
            } else {
                Some(hostname.to_string())
            },
            device_kind: LanDeviceKind::Unknown,
            friendly_name: None,
            discovery_sources: Vec::new(),
        });
    }
    devices
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_arp_fixture() {
        let sample = "IP address       HW type     Flags       HW address            Mask     Device\n\
                      192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        wlan0\n";
        let devices = parse_proc_arp_table(sample, None);
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].ip_address, "192.168.1.1");
    }
}
