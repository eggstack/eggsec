//! Deterministic port-scan demo for authorized lab UI (`target fixture`).

use super::{PortProtocol, PortResult, PortScanResults, PortStatus};

pub fn is_fixture_target(target: &str) -> bool {
    target.eq_ignore_ascii_case("fixture") || target.eq_ignore_ascii_case("fixture.lab")
}

/// IoT-style demo host with common exposed services (no network I/O).
pub fn demo_port_scan_results() -> PortScanResults {
    let open_ports = vec![
        PortResult {
            port: 22,
            status: PortStatus::Open,
            protocol: PortProtocol::Tcp,
            service: "ssh".to_string(),
        },
        PortResult {
            port: 80,
            status: PortStatus::Open,
            protocol: PortProtocol::Tcp,
            service: "http".to_string(),
        },
        PortResult {
            port: 443,
            status: PortStatus::Open,
            protocol: PortProtocol::Tcp,
            service: "https".to_string(),
        },
        PortResult {
            port: 1883,
            status: PortStatus::Open,
            protocol: PortProtocol::Tcp,
            service: "mqtt".to_string(),
        },
        PortResult {
            port: 5683,
            status: PortStatus::Open,
            protocol: PortProtocol::Udp,
            service: "coap".to_string(),
        },
        PortResult {
            port: 8080,
            status: PortStatus::Open,
            protocol: PortProtocol::Tcp,
            service: "http-proxy".to_string(),
        },
        PortResult {
            port: 23,
            status: PortStatus::Filtered,
            protocol: PortProtocol::Tcp,
            service: "telnet".to_string(),
        },
    ];
    let total_open = open_ports
        .iter()
        .filter(|p| p.status == PortStatus::Open)
        .count();
    PortScanResults {
        host: "fixture.lab".to_string(),
        ports_scanned: open_ports.len() as u32,
        total_open_ports: total_open,
        open_ports,
        results_truncated: false,
        duration_ms: 12,
        spoof_stats: None,
        #[cfg(feature = "udp-scan")]
        udp_host_state: None,
        #[cfg(feature = "udp-scan")]
        udp_evidence: None,
    }
}
