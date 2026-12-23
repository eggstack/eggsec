//! Shared helpers for wireless/LAN/BLE device selection and packet handoff.

use eggsec_runtime::request::{
    BleScanParams, FingerprintParams, LanDiscoverParams, PipelineParams, PortScanParams,
    ReconParams, TaskKind, WirelessParams,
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
            depth: eggsec_runtime::request::LanDiscoverDepth::Quick,
        }),
        requested_by: None,
        surface: RuntimeSurface::TuiManual,
        labels: vec![],
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceScanKind {
    PortScanQuick,
    PortScanFull,
    Fingerprint,
    Recon,
    ProbePipeline,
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

pub fn port_scan_full_device_request(target: &str) -> RunRequest {
    RunRequest {
        task_kind: TaskKind::PortScan(PortScanParams {
            target: target.to_string(),
            ports: Some("1-1024".to_string()),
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

pub fn fingerprint_device_request(target: &str) -> RunRequest {
    RunRequest {
        task_kind: TaskKind::Fingerprint(FingerprintParams {
            target: target.to_string(),
            ports: None,
            timeout_secs: None,
            concurrency: None,
        }),
        requested_by: None,
        surface: RuntimeSurface::TuiManual,
        labels: vec![],
    }
}

pub fn recon_device_request(target: &str) -> RunRequest {
    RunRequest {
        task_kind: TaskKind::Recon(ReconParams {
            target: target.to_string(),
            modules: None,
        }),
        requested_by: None,
        surface: RuntimeSurface::TuiManual,
        labels: vec![],
    }
}

/// Port scan + fingerprint stages via existing `pipeline` quick profile.
pub fn device_probe_pipeline_request(target: &str) -> RunRequest {
    RunRequest {
        task_kind: TaskKind::Pipeline(PipelineParams {
            target: target.to_string(),
            profile: Some("quick".to_string()),
            output_format: None,
            output_file: None,
            session_path: None,
        }),
        requested_by: None,
        surface: RuntimeSurface::TuiManual,
        labels: vec![],
    }
}

pub fn device_scan_request(kind: DeviceScanKind, target: &str) -> RunRequest {
    match kind {
        DeviceScanKind::PortScanQuick => port_scan_device_request(target),
        DeviceScanKind::PortScanFull => port_scan_full_device_request(target),
        DeviceScanKind::Fingerprint => fingerprint_device_request(target),
        DeviceScanKind::Recon => recon_device_request(target),
        DeviceScanKind::ProbePipeline => device_probe_pipeline_request(target),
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
