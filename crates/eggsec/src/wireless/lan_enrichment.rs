//! Optional mDNS / SSDP enrichment for LAN discovery (read-only, no credential capture).

use super::lan::{LanDevice, LanDeviceKind};
use crate::error::{EggsecError, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Discovery depth for [`super::lan::discover_lan_devices`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LanDiscoverDepth {
    #[default]
    Quick,
    Enriched,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceDiscoveryRecord {
    pub ip_address: String,
    pub friendly_name: Option<String>,
    pub service_type: Option<String>,
    pub source: String,
    pub device_kind: LanDeviceKind,
}

/// Parse `avahi-browse -art` output (one service per line group).
pub fn parse_avahi_browse(output: &str) -> Vec<ServiceDiscoveryRecord> {
    let mut records = Vec::new();
    let mut pending_service: Option<String> = None;
    let mut pending_name: Option<String> = None;
    for line in output.lines() {
        let line = line.trim();
        if line.starts_with('+') || line.starts_with('=') {
            let (name, service) = parse_avahi_service_line(line);
            if let Some(name) = name {
                pending_name = Some(name);
            }
            if let Some(service) = service {
                pending_service = Some(service);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("hostname = [") {
            let ip = rest.trim_end_matches(']');
            if ip.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                let service = pending_service.as_deref().unwrap_or("");
                records.push(ServiceDiscoveryRecord {
                    ip_address: ip.to_string(),
                    friendly_name: pending_name.clone(),
                    service_type: pending_service.clone(),
                    source: "mdns".to_string(),
                    device_kind: classify_service_type(service),
                });
            }
        }
    }
    merge_by_ip(records)
}

/// Parse SSDP HTTP description snippets or NOTIFY lines for friendly names.
pub fn parse_ssdp_responses(body: &str) -> Vec<ServiceDiscoveryRecord> {
    let mut records = Vec::new();
    let mut current_ip = String::new();
    let mut friendly = None;
    let mut server = None;
    for line in body.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("http://") && lower.contains(':') {
            if let Some(host) = line
                .trim()
                .strip_prefix("http://")
                .and_then(|s| s.split('/').next())
                .and_then(|s| s.split(':').next())
            {
                current_ip = host.to_string();
            }
        }
        if let Some(rest) = line
            .strip_prefix("LOCATION:")
            .or_else(|| line.strip_prefix("Location:"))
        {
            if let Some(host) = rest
                .trim()
                .strip_prefix("http://")
                .and_then(|s| s.split('/').next())
                .and_then(|s| s.split(':').next())
            {
                current_ip = host.to_string();
            }
        }
        if let Some(rest) = line
            .strip_prefix("SERVER:")
            .or_else(|| line.strip_prefix("Server:"))
        {
            server = Some(rest.trim().to_string());
        }
        if let Some(rest) = line
            .strip_prefix("USN:")
            .or_else(|| line.strip_prefix("Usn:"))
        {
            friendly = Some(rest.trim().to_string());
        }
        if lower.contains("<friendlyname>") {
            let inner = line
                .split('>')
                .nth(1)
                .and_then(|s| s.split('<').next())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if inner.is_some() {
                friendly = inner.map(|s| s.to_string());
            }
        }
        if lower.contains("<modelname>") && friendly.is_none() {
            let inner = line
                .split('>')
                .nth(1)
                .and_then(|s| s.split('<').next())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if inner.is_some() {
                friendly = inner.map(|s| s.to_string());
            }
        }
    }
    if !current_ip.is_empty() {
        let kind = classify_ssdp_server(server.as_deref());
        records.push(ServiceDiscoveryRecord {
            ip_address: current_ip,
            friendly_name: friendly,
            service_type: server,
            source: "ssdp".to_string(),
            device_kind: kind,
        });
    }
    records
}

/// Parse a `+` / `=` service line from `avahi-browse -art` (semicolon or whitespace fields).
fn parse_avahi_service_line(line: &str) -> (Option<String>, Option<String>) {
    let parts: Vec<&str> = if line.contains(';') {
        line.split(';').collect()
    } else {
        line.split_whitespace().collect()
    };
    if parts.len() < 6 {
        return (None, None);
    }
    (Some(parts[3].to_string()), Some(parts[4].to_string()))
}

fn merge_by_ip(mut records: Vec<ServiceDiscoveryRecord>) -> Vec<ServiceDiscoveryRecord> {
    let mut map: HashMap<String, ServiceDiscoveryRecord> = HashMap::new();
    for rec in records.drain(..) {
        if rec.ip_address.is_empty() {
            continue;
        }
        map.entry(rec.ip_address.clone())
            .and_modify(|e| {
                if e.friendly_name.is_none() {
                    e.friendly_name = rec.friendly_name.clone();
                }
                if e.device_kind == LanDeviceKind::Unknown {
                    e.device_kind = rec.device_kind;
                }
            })
            .or_insert(rec);
    }
    map.into_values().collect()
}

pub fn classify_service_type(service: &str) -> LanDeviceKind {
    let s = service.to_ascii_lowercase();
    if s.contains("_googlecast") || s.contains("_airplay") || s.contains("_raop") {
        LanDeviceKind::Tv
    } else if s.contains("_ipp") || s.contains("_printer") {
        LanDeviceKind::Printer
    } else if s.contains("_smb") || s.contains("_afpovertcp") || s.contains("_adisk") {
        LanDeviceKind::Nas
    } else if s.contains("_http._tcp") {
        LanDeviceKind::Iot
    } else {
        LanDeviceKind::Unknown
    }
}

fn classify_ssdp_server(server: Option<&str>) -> LanDeviceKind {
    let s = server.unwrap_or("").to_ascii_lowercase();
    if s.contains("router") || s.contains("upnp") && s.contains("igd") {
        LanDeviceKind::Router
    } else if s.contains("tv") || s.contains("roku") || s.contains("dlna") {
        LanDeviceKind::Tv
    } else if s.contains("nas") || s.contains("synology") || s.contains("qnap") {
        LanDeviceKind::Nas
    } else if s.contains("camera") || s.contains("onvif") {
        LanDeviceKind::Camera
    } else {
        LanDeviceKind::Unknown
    }
}

/// Merge enrichment records into ARP/neighbor devices by IP.
pub fn merge_enrichment(devices: &mut Vec<LanDevice>, records: &[ServiceDiscoveryRecord]) {
    let by_ip: HashMap<_, _> = records
        .iter()
        .filter(|r| !r.ip_address.is_empty())
        .map(|r| (r.ip_address.as_str(), r))
        .collect();
    for dev in devices.iter_mut() {
        let Some(rec) = by_ip.get(dev.ip_address.as_str()) else {
            continue;
        };
        dev.discovery_sources.push(rec.source.clone());
        if dev.friendly_name.is_none() {
            dev.friendly_name = rec.friendly_name.clone();
        }
        if dev.device_kind == LanDeviceKind::Unknown {
            dev.device_kind = rec.device_kind;
        }
    }
    for rec in records {
        if devices.iter().any(|d| d.ip_address == rec.ip_address) {
            continue;
        }
        devices.push(LanDevice {
            ip_address: rec.ip_address.clone(),
            mac_address: None,
            interface: None,
            state: "mdns/ssdp".to_string(),
            hostname: None,
            device_kind: rec.device_kind,
            friendly_name: rec.friendly_name.clone(),
            discovery_sources: vec![rec.source.clone()],
        });
    }
}

pub async fn enriched_pass_from_subprocess() -> Result<Vec<ServiceDiscoveryRecord>> {
    use tokio::process::Command;

    let mut records = Vec::new();
    if let Ok(output) = Command::new("avahi-browse").args(["-art"]).output().await {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            records.extend(parse_avahi_browse(&stdout));
        } else {
            tracing::debug!(
                "avahi-browse failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    } else {
        tracing::debug!("avahi-browse not available for enriched LAN discovery");
    }

    // SSDP M-SEARCH is a small UDP exchange; fixture tests use parsers only.
    if let Ok(sock) = tokio::net::UdpSocket::bind("0.0.0.0:0").await {
        let probe = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n";
        let dest: std::net::SocketAddr =
            "239.255.255.250:1900"
                .parse()
                .map_err(|e: std::net::AddrParseError| {
                    EggsecError::Network(format!("SSDP multicast address invalid: {e}"))
                })?;
        if sock.send_to(probe, dest).await.is_ok() {
            let mut buf = vec![0u8; 4096];
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
            while tokio::time::Instant::now() < deadline {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                match tokio::time::timeout(remaining, sock.recv_from(&mut buf)).await {
                    Ok(Ok((n, _))) => {
                        let text = String::from_utf8_lossy(&buf[..n]);
                        records.extend(parse_ssdp_responses(&text));
                    }
                    _ => break,
                }
            }
        }
    }

    Ok(records)
}

pub fn fixture_enriched_records() -> Vec<ServiceDiscoveryRecord> {
    let avahi = parse_avahi_browse(include_str!(
        "../../tests/fixtures/wireless/avahi-browse-art.txt"
    ));
    let ssdp = parse_ssdp_responses(include_str!(
        "../../tests/fixtures/wireless/ssdp-notify.txt"
    ));
    let mut all = avahi;
    all.extend(ssdp);
    merge_by_ip(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn avahi_fixture_typed_labels() {
        let recs = parse_avahi_browse(include_str!(
            "../../tests/fixtures/wireless/avahi-browse-art.txt"
        ));
        assert!(!recs.is_empty());
        assert!(recs.iter().any(|r| r.ip_address == "192.168.1.10"));
        assert!(recs.iter().any(|r| r.device_kind == LanDeviceKind::Printer));
    }

    #[test]
    fn ssdp_fixture_router_kind() {
        let recs = parse_ssdp_responses(include_str!(
            "../../tests/fixtures/wireless/ssdp-notify.txt"
        ));
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].device_kind, LanDeviceKind::Router);
        assert_eq!(recs[0].ip_address, "192.168.1.1");
    }
}
