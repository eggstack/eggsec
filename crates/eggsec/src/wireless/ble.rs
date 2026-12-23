//! Bluetooth Low Energy passive discovery (Linux BlueZ / macOS system_profiler).

use crate::error::{EggsecError, Result};
use serde::{Deserialize, Serialize};
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BleDevice {
    pub address: String,
    pub name: Option<String>,
    pub rssi: Option<i32>,
    pub tx_power: Option<i32>,
    pub connectable: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BleScanResult {
    pub platform: String,
    pub devices: Vec<BleDevice>,
    pub scan_duration_secs: u64,
}

#[derive(Debug, Clone, Default)]
pub struct BleScanOptions {
    pub duration_secs: u64,
    pub dry_run: bool,
}

pub fn demo_ble_scan_result() -> BleScanResult {
    BleScanResult {
        platform: "fixture".to_string(),
        devices: vec![
            BleDevice {
                address: "AA:BB:CC:11:22:33".to_string(),
                name: Some("LabSensor".to_string()),
                rssi: Some(-58),
                tx_power: None,
                connectable: Some(true),
            },
            BleDevice {
                address: "DD:EE:FF:44:55:66".to_string(),
                name: Some("IoT-Hub".to_string()),
                rssi: Some(-72),
                tx_power: Some(-8),
                connectable: Some(false),
            },
            BleDevice {
                address: "12:34:56:78:9A:BC".to_string(),
                name: None,
                rssi: Some(-65),
                tx_power: None,
                connectable: None,
            },
        ],
        scan_duration_secs: 1,
    }
}

pub async fn scan_ble_devices(opts: BleScanOptions) -> Result<BleScanResult> {
    if std::env::var("EGGSEC_BLE_FIXTURE")
        .map(|v| v == "1")
        .unwrap_or(false)
    {
        return Ok(demo_ble_scan_result());
    }
    if opts.dry_run {
        return Ok(BleScanResult {
            platform: "dry-run".to_string(),
            devices: Vec::new(),
            scan_duration_secs: 0,
        });
    }

    if cfg!(target_os = "linux") {
        scan_linux(opts).await
    } else if cfg!(target_os = "macos") {
        scan_macos(opts).await
    } else {
        Err(EggsecError::Config(
            "BLE scan is supported only on Linux and macOS".to_string(),
        ))
    }
}

async fn scan_linux(opts: BleScanOptions) -> Result<BleScanResult> {
    use tokio::process::Command;

    let start = Instant::now();
    let timeout_secs = opts.duration_secs.clamp(5, 60);

    let shell_cmd = format!(
        "timeout {timeout_secs} bluetoothctl scan on >/dev/null 2>&1 || true; bluetoothctl devices"
    );
    let output = Command::new("sh")
        .arg("-c")
        .arg(&shell_cmd)
        .output()
        .await
        .map_err(|e| EggsecError::Network(format!("bluetoothctl failed: {e}")))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let devices = parse_bluetoothctl_devices(&stdout);

    Ok(BleScanResult {
        platform: "linux-bluetoothctl".to_string(),
        devices,
        scan_duration_secs: start.elapsed().as_secs().max(timeout_secs),
    })
}

async fn scan_macos(opts: BleScanOptions) -> Result<BleScanResult> {
    use tokio::process::Command;

    let start = Instant::now();
    let output = Command::new("system_profiler")
        .args(["SPBluetoothDataType", "-detailLevel", "full"])
        .output()
        .await
        .map_err(|e| EggsecError::Network(format!("system_profiler failed: {e}")))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let devices = parse_system_profiler_bluetooth(&stdout);

    let duration = start.elapsed().as_secs().max(opts.duration_secs.min(1));

    Ok(BleScanResult {
        platform: "macos-system-profiler".to_string(),
        devices,
        scan_duration_secs: duration,
    })
}

pub fn parse_bluetoothctl_devices(output: &str) -> Vec<BleDevice> {
    let mut devices = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("Device ") else {
            continue;
        };
        let mut parts = rest.splitn(2, ' ');
        let address = parts.next().unwrap_or_default().to_string();
        let name = parts.next().map(|s| s.trim().to_string());
        if address.contains(':') {
            devices.push(BleDevice {
                address,
                name,
                rssi: None,
                tx_power: None,
                connectable: None,
            });
        }
    }
    devices
}

pub fn parse_system_profiler_bluetooth(output: &str) -> Vec<BleDevice> {
    let mut devices = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_addr: Option<String> = None;
    let mut current_rssi: Option<i32> = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.ends_with(':') && !trimmed.contains("Address") {
            if let (Some(addr), _) = (current_addr.take(), current_name.take()) {
                devices.push(BleDevice {
                    address: addr,
                    name: current_name.take(),
                    rssi: current_rssi.take(),
                    tx_power: None,
                    connectable: None,
                });
            }
            current_name = Some(trimmed.trim_end_matches(':').to_string());
        } else if trimmed.starts_with("Address:") {
            current_addr = Some(trimmed.replace("Address:", "").trim().to_string());
        } else if trimmed.starts_with("RSSI:") {
            current_rssi = trimmed.replace("RSSI:", "").trim().parse().ok();
        }
    }
    if let Some(addr) = current_addr {
        devices.push(BleDevice {
            address: addr,
            name: current_name,
            rssi: current_rssi,
            tx_power: None,
            connectable: None,
        });
    }
    devices
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bluetoothctl_fixture() {
        let sample = "[CHG] Device AA:BB:CC:DD:EE:FF RSSI: -60\n\
                      Device AA:BB:CC:DD:EE:FF SensorTag\n";
        let devs = parse_bluetoothctl_devices(sample);
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].name.as_deref(), Some("SensorTag"));
    }
}
