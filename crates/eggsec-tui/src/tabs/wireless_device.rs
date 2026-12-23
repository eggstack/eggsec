//! Shared helpers for wireless/LAN/BLE device selection and packet handoff.

use eggsec_runtime::request::{
    BleScanParams, LanDiscoverParams, PortScanParams, TaskKind, WirelessParams,
};
use eggsec_runtime::{RunRequest, RuntimeSurface};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketHandoff {
    pub interface: String,
    pub filter: String,
}

pub fn ble_scan_request(duration_secs: u32) -> RunRequest {
    RunRequest {
        task_kind: TaskKind::BleScan(BleScanParams {
            duration_secs: Some(duration_secs),
            dry_run: false,
        }),
        requested_by: None,
        surface: RuntimeSurface::TuiManual,
        labels: vec![],
    }
}

pub fn wireless_scan_request(interface: &str) -> RunRequest {
    RunRequest {
        task_kind: TaskKind::Wireless(WirelessParams {
            interface: Some(interface.to_string()),
            duration_secs: None,
        }),
        requested_by: None,
        surface: RuntimeSurface::TuiManual,
        labels: vec![],
    }
}

pub fn lan_discover_request(interface: Option<String>) -> RunRequest {
    RunRequest {
        task_kind: TaskKind::LanDiscover(LanDiscoverParams {
            interface,
            dry_run: false,
        }),
        requested_by: None,
        surface: RuntimeSurface::TuiManual,
        labels: vec![],
    }
}

/// Conservative port scan against a LAN host (existing `port-scan` operation).
pub fn port_scan_device_request(target: &str) -> RunRequest {
    RunRequest {
        task_kind: TaskKind::PortScan(PortScanParams {
            target: target.to_string(),
            ports: Some("22,80,443,8080".to_string()),
            scan_type: None,
            timeout_ms: None,
            concurrency: None,
            udp: None,
        }),
        requested_by: None,
        surface: RuntimeSurface::TuiManual,
        labels: vec![],
    }
}

pub fn packet_filter_for_lan_ip(ip: &str) -> String {
    format!("host {ip}")
}

pub fn packet_filter_for_wifi_bssid(bssid: &str) -> String {
    format!("wlan addr {bssid}")
}

pub fn packet_filter_for_ble_address(addr: &str) -> String {
    format!("ether host {addr}")
}

pub fn packet_handoff_for_interface(interface: &str, filter: &str) -> PacketHandoff {
    PacketHandoff {
        interface: if interface.is_empty() {
            "any".to_string()
        } else {
            interface.to_string()
        },
        filter: filter.to_string(),
    }
}
