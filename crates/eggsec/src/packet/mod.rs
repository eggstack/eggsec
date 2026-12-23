pub mod capture;
pub mod craft;
pub mod fixture;
pub mod hexdump;
pub mod parse_impl;
pub mod traceroute;
pub mod types;
pub mod validation;

pub use capture::{CaptureBuilder, CaptureConfig, CaptureError, CaptureStats, PacketCapture};
pub use craft::PacketBuilder;
pub use hexdump::{hexdump, hexdump_with_offset};
pub use traceroute::{TracerouteConfig, TracerouteError, TracerouteHop, TracerouteResult};
pub use types::ParsedPacket;
pub use types::{
    AppLayer, DnsAnswer, DnsQuestion, DnsRecord, EthernetFrame, HttpHeader, HttpRequest,
    HttpResponse, IcmpHeader, IpFlags, IpOption, IpPacket, TcpFlags, TcpHeader, TcpOption,
    TlsClientHello, TlsHandshake, TlsServerHello, TransportProtocol, UdpHeader,
};

#[cfg(feature = "packet-inspection")]
#[cfg(feature = "cli")]
pub mod cli;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketInfo {
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub ethernet: Option<EthernetFrame>,
    pub ip: Option<IpPacket>,
    pub transport: Option<TransportProtocol>,
    pub app: Option<AppLayer>,
    pub raw_size: usize,
    pub hex_dump: String,
}

/// Cap hex payload size in wire/task results so TUI and JSON stay bounded.
pub fn truncate_packet_info_for_transport(mut info: PacketInfo) -> PacketInfo {
    const HEX_CAP: usize = 512;
    if info.hex_dump.len() > HEX_CAP {
        info.hex_dump.truncate(HEX_CAP);
        info.hex_dump.push_str("\n… (truncated)");
    }
    info
}

/// Layer-oriented decode lines for CLI/TUI (Wireshark-style summary).
pub fn format_decoded_lines(info: &PacketInfo) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!(
        "Frame: {} bytes · {}",
        info.raw_size,
        info.timestamp.format("%H:%M:%S%.3f")
    ));
    lines.push(info.summary());
    if let Some(ref eth) = info.ethernet {
        lines.push(format!("Ethernet: {} → {}", eth.src_mac, eth.dst_mac));
    }
    if let Some(ref ip) = info.ip {
        lines.push(format!(
            "{}: {} → {} (ttl {})",
            ip.protocol_name,
            ip.src_ip(),
            ip.dst_ip(),
            ip.ttl
        ));
    }
    if let Some(ref trans) = info.transport {
        use types::TransportProtocol;
        match trans {
            TransportProtocol::Tcp(tcp) => {
                lines.push(format!(
                    "TCP: {} → {} seq={} ack={} flags=[{}]",
                    tcp.src_port,
                    tcp.dst_port,
                    tcp.seq_num,
                    tcp.ack_num,
                    tcp.flags.to_string()
                ));
            }
            TransportProtocol::Udp(udp) => {
                lines.push(format!("UDP: {} → {}", udp.src_port, udp.dst_port));
            }
            TransportProtocol::Icmp(icmp) => {
                lines.push(format!(
                    "ICMP: type={} code={}",
                    icmp.icmp_type, icmp.icmp_code
                ));
            }
            TransportProtocol::Unknown(_) => {}
        }
    }
    if let Some(ref app) = info.app {
        use types::AppLayer;
        match app {
            AppLayer::Http(req) => {
                lines.push(format!("HTTP: {} {} {}", req.method, req.uri, req.version));
            }
            AppLayer::Dns(dns) => {
                lines.push(format!("DNS: id={} {}", dns.transaction_id, dns.query_type));
            }
            AppLayer::Tls(tls) => {
                lines.push(format!("TLS: {} {}", tls.handshake_type, tls.version));
            }
            AppLayer::Unknown => {}
        }
    }
    if !info.hex_dump.is_empty() {
        lines.push(String::new());
        lines.extend(info.hex_dump.lines().map(str::to_string));
    }
    lines
}

impl PacketInfo {
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();

        if let Some(ref eth) = self.ethernet {
            parts.push(format!("{} → {}", eth.src_mac, eth.dst_mac));
        }

        if let Some(ref ip) = self.ip {
            parts.push(format!("{} → {}", ip.src_ip(), ip.dst_ip()));
        }

        if let Some(ref trans) = self.transport {
            match trans {
                TransportProtocol::Tcp(tcp) => {
                    parts.push(format!("TCP {} → {}", tcp.src_port, tcp.dst_port));
                    if tcp.flags.syn {
                        parts.push("SYN".to_string());
                    }
                    if tcp.flags.ack {
                        parts.push("ACK".to_string());
                    }
                    if tcp.flags.fin {
                        parts.push("FIN".to_string());
                    }
                    if tcp.flags.rst {
                        parts.push("RST".to_string());
                    }
                }
                TransportProtocol::Udp(udp) => {
                    parts.push(format!("UDP {} → {}", udp.src_port, udp.dst_port));
                }
                TransportProtocol::Icmp(icmp) => {
                    parts.push(format!("ICMP type:{}", icmp.icmp_type));
                }
                TransportProtocol::Unknown(_) => {}
            }
        }

        if let Some(ref app) = self.app {
            match app {
                AppLayer::Http(req) => {
                    parts.push(format!("HTTP {}", req.method));
                }
                AppLayer::Dns(dns) => {
                    parts.push(format!("DNS {} {}", dns.transaction_id, dns.query_type));
                }
                AppLayer::Tls(tls) => {
                    parts.push(format!("TLS {}", tls.handshake_type));
                }
                AppLayer::Unknown => {}
            }
        }

        parts.join(" | ")
    }
}
