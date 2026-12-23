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
}
