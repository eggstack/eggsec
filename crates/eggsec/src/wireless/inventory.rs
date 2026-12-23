//! Local Wi-Fi adapter inventory (Linux and macOS).

use crate::error::{EggsecError, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WirelessAdapter {
    pub name: String,
    pub mac_address: Option<String>,
    pub state: String,
    pub driver: Option<String>,
    pub phy: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WirelessInventoryResult {
    pub platform: String,
    pub adapters: Vec<WirelessAdapter>,
}

pub async fn collect_wireless_inventory() -> Result<WirelessInventoryResult> {
    if cfg!(target_os = "linux") {
        collect_linux().await
    } else if cfg!(target_os = "macos") {
        collect_macos().await
    } else {
        Err(EggsecError::Config(
            "Wireless inventory is supported only on Linux and macOS".to_string(),
        ))
    }
}

async fn collect_linux() -> Result<WirelessInventoryResult> {
    use tokio::process::Command;

    let mut adapters = match Command::new("iw").arg("dev").output().await {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            parse_iw_dev(&stdout)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(EggsecError::Network(format!("iw dev failed: {e}"))),
    };

    if adapters.is_empty() {
        // Fallback: glob common wlan names from /sys/class/net
        adapters = parse_sys_class_net_wireless();
    }

    if adapters.is_empty() {
        return Err(EggsecError::Config(
            "no wireless adapters found (install `iw` and wireless-tools, or ensure wlan interfaces exist)"
                .to_string(),
        ));
    }

    Ok(WirelessInventoryResult {
        platform: "linux".to_string(),
        adapters,
    })
}

fn parse_iw_dev(output: &str) -> Vec<WirelessAdapter> {
    let mut adapters = Vec::new();
    let mut name = String::new();
    let mut mac = None::<String>;
    let mut state = "unknown".to_string();
    let mut phy = None::<String>;

    for line in output.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("Interface ") {
            if !name.is_empty() {
                adapters.push(WirelessAdapter {
                    name: std::mem::take(&mut name),
                    mac_address: mac.take(),
                    state: std::mem::take(&mut state),
                    driver: None,
                    phy: phy.take(),
                });
            }
            name = rest.to_string();
            state = "unknown".to_string();
            mac = None;
            phy = None;
        } else if let Some(rest) = line.strip_prefix("addr ") {
            mac = Some(rest.to_string());
        } else if line.starts_with("type ") {
            state = line.replace("type ", "");
        } else if let Some(rest) = line.strip_prefix("wiphy ") {
            phy = Some(rest.to_string());
        }
    }
    if !name.is_empty() {
        adapters.push(WirelessAdapter {
            name,
            mac_address: mac,
            state,
            driver: None,
            phy,
        });
    }
    adapters
}

fn parse_sys_class_net_wireless() -> Vec<WirelessAdapter> {
    let mut adapters = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return adapters;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let wireless_path = entry.path().join("wireless");
        if wireless_path.exists() {
            adapters.push(WirelessAdapter {
                name,
                mac_address: None,
                state: "present".to_string(),
                driver: None,
                phy: None,
            });
        }
    }
    adapters
}

async fn collect_macos() -> Result<WirelessInventoryResult> {
    use tokio::process::Command;

    let output = Command::new("networksetup")
        .arg("-listallhardwareports")
        .output()
        .await
        .map_err(|e| EggsecError::Network(format!("networksetup failed: {e}")))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let adapters = parse_networksetup_hardware_ports(&stdout);

    Ok(WirelessInventoryResult {
        platform: "macos".to_string(),
        adapters,
    })
}

fn parse_networksetup_hardware_ports(output: &str) -> Vec<WirelessAdapter> {
    let mut adapters = Vec::new();
    let mut current_device: Option<String> = None;
    let mut current_port: Option<String> = None;
    let mut current_mac: Option<String> = None;
    let mut is_wifi = false;

    for line in output.lines() {
        let line = line.trim();
        if line.starts_with("Hardware Port:") {
            if is_wifi {
                if let Some(name) = current_device.take() {
                    adapters.push(WirelessAdapter {
                        name,
                        mac_address: current_mac.take(),
                        state: current_port.unwrap_or_else(|| "Wi-Fi".to_string()),
                        driver: None,
                        phy: None,
                    });
                }
            }
            is_wifi = line.contains("Wi-Fi") || line.contains("AirPort");
            current_port = Some(line.replace("Hardware Port:", "").trim().to_string());
            current_device = None;
            current_mac = None;
        } else if line.starts_with("Device:") {
            current_device = Some(line.replace("Device:", "").trim().to_string());
        } else if line.starts_with("Ethernet Address:") || line.starts_with("Address:") {
            let mac = line
                .split(':')
                .skip(1)
                .collect::<Vec<_>>()
                .join(":")
                .trim()
                .to_string();
            if !mac.is_empty() {
                current_mac = Some(mac);
            }
        }
    }
    if is_wifi {
        if let Some(name) = current_device.take() {
            adapters.push(WirelessAdapter {
                name,
                mac_address: current_mac.take(),
                state: current_port.unwrap_or_else(|| "Wi-Fi".to_string()),
                driver: None,
                phy: None,
            });
        }
    }
    adapters
}

/// Parse macOS `airport -s` scan table into networks (shared with scanner).
pub fn parse_airport_scan(output: &str) -> Vec<super::WirelessNetwork> {
    let mut networks = Vec::new();
    for line in output.lines().skip(1) {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with("WARNING:") {
            continue;
        }
        // SSID BSSID RSSI CHANNEL HT CC SECURITY
        let parts: Vec<&str> = line.split_whitespace().collect();
        // Trailing columns: BSSID RSSI CHANNEL HT CC SECURITY (SSID may contain spaces).
        if parts.len() < 7 {
            continue;
        }
        let bssid = parts[parts.len() - 6];
        if !bssid.contains(':') {
            continue;
        }
        let rssi: i32 = parts[parts.len() - 5].parse().unwrap_or(-100);
        let channel: u8 = parts[parts.len() - 4].parse().unwrap_or(0);
        let security_raw = parts[parts.len() - 1];
        let ssid = parts[..parts.len() - 6].join(" ");
        let is_hidden = ssid.is_empty();
        let security_type = map_airport_security(security_raw);
        networks.push(super::WirelessNetwork {
            ssid: if is_hidden {
                "<hidden>".to_string()
            } else {
                ssid
            },
            bssid: bssid.to_string(),
            channel,
            security_type,
            signal_strength: rssi,
            last_seen: String::new(),
            wps_enabled: false,
            is_hidden,
            transition_mode: security_raw.contains("WPA2/WPA3")
                || security_raw.contains("transition"),
        });
    }
    networks
}

/// Parse macOS `system_profiler SPAirPortDataType` (Current + Other Local Wi‑Fi Networks).
pub fn parse_system_profiler_wifi_scan(
    output: &str,
    interface: &str,
) -> Vec<super::WirelessNetwork> {
    let Some(section) = extract_system_profiler_interface_section(output, interface) else {
        return Vec::new();
    };

    let mut networks = Vec::new();
    let mut section_kind: Option<SystemProfilerWifiSection> = None;
    let mut current: Option<SystemProfilerNetworkFields> = None;

    let flush = |section_kind: &Option<SystemProfilerWifiSection>,
                 current: &mut Option<SystemProfilerNetworkFields>,
                 networks: &mut Vec<super::WirelessNetwork>| {
        if let (Some(kind), Some(fields)) = (section_kind, current.take()) {
            if let Some(net) = fields.into_wireless_network(*kind) {
                networks.push(net);
            }
        }
    };

    for line in section.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "Current Network Information:" {
            flush(&section_kind, &mut current, &mut networks);
            section_kind = Some(SystemProfilerWifiSection::Current);
            continue;
        }
        if trimmed == "Other Local Wi-Fi Networks:" {
            flush(&section_kind, &mut current, &mut networks);
            section_kind = Some(SystemProfilerWifiSection::Other);
            continue;
        }
        if section_kind.is_none() {
            continue;
        }
        if let Some((key, value)) = split_profiler_key_value(trimmed) {
            if system_profiler_network_property_key(key) {
                if let Some(fields) = current.as_mut() {
                    fields.apply_property(key, value);
                }
            }
            continue;
        }
        if trimmed.ends_with(':') {
            let name = trimmed.trim_end_matches(':').trim();
            if name.is_empty() || system_profiler_network_property_key(name) {
                continue;
            }
            flush(&section_kind, &mut current, &mut networks);
            current = Some(SystemProfilerNetworkFields::new(name));
        }
    }
    flush(&section_kind, &mut current, &mut networks);
    networks
}

#[derive(Clone, Copy)]
enum SystemProfilerWifiSection {
    Current,
    Other,
}

struct SystemProfilerNetworkFields {
    ssid: String,
    bssid: Option<String>,
    channel: u8,
    security_raw: String,
    signal_strength: i32,
}

impl SystemProfilerNetworkFields {
    fn new(ssid: impl Into<String>) -> Self {
        Self {
            ssid: ssid.into(),
            bssid: None,
            channel: 0,
            security_raw: String::new(),
            signal_strength: -100,
        }
    }

    fn apply_property(&mut self, key: &str, value: &str) {
        match key {
            "BSSID" => self.bssid = Some(value.to_string()),
            "Channel" => self.channel = parse_profiler_channel(value),
            "Security" => self.security_raw = value.to_string(),
            "Signal / Noise" => self.signal_strength = parse_profiler_signal(value),
            _ => {}
        }
    }

    fn into_wireless_network(
        self,
        _section: SystemProfilerWifiSection,
    ) -> Option<super::WirelessNetwork> {
        let is_redacted = self.ssid.eq_ignore_ascii_case("<redacted>");
        let is_hidden = self.ssid.eq_ignore_ascii_case("<hidden>");
        if self.ssid.is_empty() {
            return None;
        }
        let bssid = self
            .bssid
            .filter(|m| m.contains(':'))
            .unwrap_or_else(|| synthetic_bssid_for_ssid(&self.ssid, self.channel));
        let security_type = map_airport_security(&self.security_raw);
        let security_upper = self.security_raw.to_uppercase();
        Some(super::WirelessNetwork {
            ssid: if is_redacted {
                "<redacted>".to_string()
            } else {
                self.ssid
            },
            bssid,
            channel: self.channel,
            security_type,
            signal_strength: self.signal_strength,
            last_seen: String::new(),
            wps_enabled: false,
            is_hidden,
            transition_mode: security_upper.contains("WPA3") && security_upper.contains("WPA2"),
        })
    }
}

fn split_profiler_key_value(line: &str) -> Option<(&str, &str)> {
    let (key, value) = line.split_once(':')?;
    let key = key.trim();
    let value = value.trim();
    if key.is_empty() || value.is_empty() {
        return None;
    }
    Some((key, value))
}

fn system_profiler_network_property_key(key: &str) -> bool {
    matches!(
        key,
        "PHY Mode"
            | "Channel"
            | "BSSID"
            | "Country Code"
            | "Network Type"
            | "Security"
            | "Signal / Noise"
            | "Transmit Rate"
            | "MCS Index"
    )
}

fn parse_profiler_channel(raw: &str) -> u8 {
    raw.split_whitespace()
        .next()
        .and_then(|p| p.parse().ok())
        .unwrap_or(0)
}

fn parse_profiler_signal(raw: &str) -> i32 {
    raw.split_whitespace()
        .next()
        .and_then(|p| p.parse().ok())
        .unwrap_or(-100)
}

fn synthetic_bssid_for_ssid(ssid: &str, channel: u8) -> String {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    ssid.hash(&mut hasher);
    channel.hash(&mut hasher);
    let hash = hasher.finish();
    format!(
        "02:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        (hash >> 40) as u8,
        (hash >> 32) as u8,
        (hash >> 24) as u8,
        (hash >> 16) as u8,
        (hash >> 8) as u8
    )
}

fn extract_system_profiler_interface_section(output: &str, interface: &str) -> Option<String> {
    let iface_header = format!("{interface}:");
    let mut in_section = false;
    let mut base_indent: Option<usize> = None;
    let mut section_lines: Vec<&str> = Vec::new();

    for line in output.lines() {
        let trimmed = line.trim();
        let indent = line.len().saturating_sub(line.trim_start().len());
        if !in_section {
            if trimmed == iface_header {
                in_section = true;
                base_indent = Some(indent);
                section_lines.push(line);
            }
            continue;
        }
        if indent == base_indent.unwrap_or(0) && trimmed.ends_with(':') && trimmed != iface_header {
            break;
        }
        section_lines.push(line);
    }

    if in_section {
        Some(section_lines.join("\n"))
    } else {
        None
    }
}

fn map_airport_security(raw: &str) -> super::SecurityType {
    let u = raw.to_uppercase();
    if u.contains("NONE") || u.contains("OPEN") {
        super::SecurityType::Open
    } else if u.contains("WPA3") {
        super::SecurityType::WPA3
    } else if u.contains("WPA2") {
        super::SecurityType::WPA2
    } else if u.contains("WPA") {
        super::SecurityType::WPA
    } else if u.contains("WEP") {
        super::SecurityType::WEP
    } else if u.contains("802.1X") || u.contains("ENTERPRISE") {
        super::SecurityType::Enterprise
    } else {
        super::SecurityType::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_iw_dev_fixture() {
        let sample = "Interface wlan0\n\tifindex 3\n\twdev 0x1\n\taddr 00:11:22:33:44:55\n\tssid off\n\ttype managed\n";
        let adapters = parse_iw_dev(sample);
        assert_eq!(adapters.len(), 1);
        assert_eq!(adapters[0].name, "wlan0");
        assert_eq!(
            adapters[0].mac_address.as_deref(),
            Some("00:11:22:33:44:55")
        );
    }

    #[test]
    fn parse_airport_fixture() {
        let sample = "                            SSID BSSID             RSSI CHANNEL HT CC SECURITY (auth/unicast/group)\n\
                      LabNet aa:bb:cc:dd:ee:ff -55  6       Y  -- WPA2(PSK/AES/AES)\n";
        let nets = parse_airport_scan(sample);
        assert_eq!(nets.len(), 1);
        assert_eq!(nets[0].ssid, "LabNet");
    }

    #[test]
    fn parse_system_profiler_wifi_fixture() {
        let sample = r#"Wi-Fi:
  Interfaces:
    en0:
      MAC Address: aa:bb:cc:dd:ee:ff
      Current Network Information:
        HomeNet:
          PHY Mode: 802.11ac
          Channel: 48 (5GHz, 80MHz)
          Security: WPA2 Personal
          Signal / Noise: -58 dBm / -90 dBm
      Other Local Wi-Fi Networks:
        Bravo:
          PHY Mode: 802.11
          Channel: 11 (2GHz, 20MHz)
          Security: WPA2 Personal
          Signal / Noise: -65 dBm / -91 dBm
        CafeGuest:
          PHY Mode: 802.11n
          BSSID: 11:22:33:44:55:66
          Channel: 6
          Security: WPA3 Personal
          Signal / Noise: -72 dBm / -94 dBm
    awdl0:
      Status: Inactive
"#;
        let nets = parse_system_profiler_wifi_scan(sample, "en0");
        assert_eq!(nets.len(), 3);
        assert_eq!(nets[0].ssid, "HomeNet");
        assert_eq!(nets[0].channel, 48);
        assert_eq!(nets[1].ssid, "Bravo");
        assert_eq!(nets[1].signal_strength, -65);
        assert_eq!(nets[2].bssid, "11:22:33:44:55:66");
        assert!(matches!(
            nets[2].security_type,
            crate::wireless::SecurityType::WPA3
        ));
    }
}
