//! Defensive LAN hygiene checks (rogue DHCP, DNS trust). No credential capture.

use crate::error::{EggsecError, Result};
use crate::types::Severity;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanHygieneFinding {
    pub category: String,
    pub severity: Severity,
    pub title: String,
    pub description: String,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpServerOffer {
    pub server_ip: String,
    pub offered_ip: String,
    pub gateway: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpRogueCheckResult {
    pub findings: Vec<LanHygieneFinding>,
    pub offers: Vec<DhcpServerOffer>,
    pub duration_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsTrustCheckResult {
    pub findings: Vec<LanHygieneFinding>,
    pub system_resolver_answer: Option<String>,
    pub reference_resolver_answer: Option<String>,
    pub duration_secs: u64,
}

#[derive(Debug, Clone, Default)]
pub struct HygieneCheckOptions {
    pub dry_run: bool,
    pub interface: Option<String>,
}

/// Parse canned DHCP offers (lab fixture).
pub fn parse_dhcp_offers_fixture(text: &str) -> Vec<DhcpServerOffer> {
    let mut offers = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut offered = String::new();
        let mut server = String::new();
        let mut gateway = None;
        let mut parts = line.split_whitespace();
        if parts.next() == Some("OFFER") {
            offered = parts.next().unwrap_or("").to_string();
        }
        for part in line.split_whitespace() {
            if let Some(v) = part.strip_prefix("server=") {
                server = v.to_string();
            } else if let Some(v) = part.strip_prefix("gateway=") {
                gateway = Some(v.to_string());
            }
        }
        if !offered.is_empty() && !server.is_empty() {
            offers.push(DhcpServerOffer {
                server_ip: server,
                offered_ip: offered,
                gateway,
            });
        }
    }
    offers
}

pub fn analyze_dhcp_offers(offers: &[DhcpServerOffer]) -> Vec<LanHygieneFinding> {
    let mut findings = Vec::new();
    let servers: std::collections::HashSet<_> =
        offers.iter().map(|o| o.server_ip.as_str()).collect();
    if servers.len() > 1 {
        findings.push(LanHygieneFinding {
            category: "lan-dhcp".to_string(),
            severity: Severity::High,
            title: "Multiple DHCP servers responded".to_string(),
            description: format!(
                "Received DHCP offers from {} distinct server(s): {}",
                servers.len(),
                servers.into_iter().collect::<Vec<_>>().join(", ")
            ),
            recommendation: "Investigate unauthorized DHCP on the LAN; verify only the expected gateway serves DHCP."
                .to_string(),
        });
    }
    let gateways: std::collections::HashSet<_> =
        offers.iter().filter_map(|o| o.gateway.as_deref()).collect();
    if gateways.len() > 1 {
        findings.push(LanHygieneFinding {
            category: "lan-dhcp".to_string(),
            severity: Severity::Medium,
            title: "Conflicting default gateways in DHCP offers".to_string(),
            description: format!(
                "DHCP offers advertised different gateways: {}",
                gateways.into_iter().collect::<Vec<_>>().join(", ")
            ),
            recommendation: "Confirm the default gateway matches your documented router; rogue gateways may indicate MITM risk."
                .to_string(),
        });
    }
    findings
}

pub async fn run_dhcp_rogue_check(opts: HygieneCheckOptions) -> Result<DhcpRogueCheckResult> {
    let start = std::time::Instant::now();
    if opts.dry_run {
        return Ok(DhcpRogueCheckResult {
            findings: Vec::new(),
            offers: Vec::new(),
            duration_secs: 0,
        });
    }
    if crate::fixture_gate::lan_hygiene_fixture_active() {
        let offers = parse_dhcp_offers_fixture(include_str!(
            "../../tests/fixtures/wireless/dhcp-offers.txt"
        ));
        let findings = analyze_dhcp_offers(&offers);
        return Ok(DhcpRogueCheckResult {
            findings,
            offers,
            duration_secs: start.elapsed().as_secs(),
        });
    }
    let offers = dhcp_discover_live(opts.interface.as_deref()).await?;
    let findings = analyze_dhcp_offers(&offers);
    Ok(DhcpRogueCheckResult {
        findings,
        offers,
        duration_secs: start.elapsed().as_secs(),
    })
}

async fn dhcp_discover_live(_interface: Option<&str>) -> Result<Vec<DhcpServerOffer>> {
    use tokio::net::UdpSocket;
    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| EggsecError::Network(format!("DHCP probe bind failed: {e}")))?;
    sock.set_broadcast(true)
        .map_err(|e| EggsecError::Network(format!("DHCP broadcast failed: {e}")))?;

    let discover = build_dhcp_discover();
    sock.send_to(&discover, "255.255.255.255:67")
        .await
        .map_err(|e| EggsecError::Network(format!("DHCPDISCOVER send failed: {e}")))?;

    let mut offers = Vec::new();
    let mut buf = [0u8; 1500];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(remaining, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => {
                if let Some(offer) = parse_dhcp_offer(&buf[..n]) {
                    offers.push(offer);
                }
            }
            _ => break,
        }
    }
    Ok(offers)
}

fn build_dhcp_discover() -> Vec<u8> {
    let mut pkt = vec![0u8; 300];
    pkt[0] = 1; // BOOTREQUEST
    pkt[1] = 1; // Ethernet
    pkt[2] = 6;
    pkt[3] = 0;
    pkt[4] = 0x39;
    pkt[5] = 0x03;
    pkt[6] = 0xF3;
    pkt[7] = 0xA6; // xid
    pkt[236] = 99;
    pkt[237] = 130;
    pkt[238] = 83;
    pkt[239] = 99;
    pkt[240] = 53; // DHCP message type
    pkt[241] = 1;
    pkt[242] = 1; // DISCOVER
    pkt
}

fn parse_dhcp_offer(buf: &[u8]) -> Option<DhcpServerOffer> {
    if buf.len() < 240 || buf[0] != 2 {
        return None;
    }
    let yiaddr = format!("{}.{}.{}.{}", buf[16], buf[17], buf[18], buf[19]);
    let mut server = format!("{}.{}.{}.{}", buf[20], buf[21], buf[22], buf[23]);
    let mut gateway = None;
    let mut i = 240usize;
    while i + 2 < buf.len() {
        let tag = buf[i];
        if tag == 255 {
            break;
        }
        if tag == 0 {
            i += 1;
            continue;
        }
        let len = buf.get(i + 1).copied()? as usize;
        let val = buf.get(i + 2..i + 2 + len)?;
        match tag {
            54 if len == 4 => {
                server = format!("{}.{}.{}.{}", val[0], val[1], val[2], val[3]);
            }
            3 if len == 4 => {
                gateway = Some(format!("{}.{}.{}.{}", val[0], val[1], val[2], val[3]));
            }
            _ => {}
        }
        i += 2 + len;
    }
    Some(DhcpServerOffer {
        server_ip: server,
        offered_ip: yiaddr,
        gateway,
    })
}

#[derive(Debug, Default)]
struct DnsTrustFixture {
    system_a: Option<String>,
    trust_a: Option<String>,
    nx_system: Option<String>,
    nx_trust: Option<String>,
    captive: Option<String>,
}

fn parse_dns_trust_fixture(text: &str) -> DnsTrustFixture {
    let mut f = DnsTrustFixture::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k.trim() {
            "SYSTEM_A" => f.system_a = Some(v.trim().to_string()),
            "TRUST_A" => f.trust_a = Some(v.trim().to_string()),
            "NXDOMAIN_SYSTEM" => f.nx_system = Some(v.trim().to_string()),
            "NXDOMAIN_TRUST" => f.nx_trust = Some(v.trim().to_string()),
            "CAPTIVE_HTTP" => f.captive = Some(v.trim().to_string()),
            _ => {}
        }
    }
    f
}

pub fn analyze_dns_trust(
    system_a: Option<&str>,
    trust_a: Option<&str>,
    nx_system: &str,
    nx_trust: &str,
    captive_code: Option<u16>,
) -> Vec<LanHygieneFinding> {
    let mut findings = Vec::new();
    if let (Some(s), Some(t)) = (system_a, trust_a) {
        if s != t {
            findings.push(LanHygieneFinding {
                category: "lan-dns".to_string(),
                severity: Severity::High,
                title: "System DNS disagrees with reference resolver".to_string(),
                description: format!(
                    "Resolver A record mismatch: system={s}, reference={t}"
                ),
                recommendation: "Verify DHCP-provided DNS and local forwarding; unexpected answers may indicate DNS spoofing."
                    .to_string(),
            });
        }
    }
    if nx_system != nx_trust {
        findings.push(LanHygieneFinding {
            category: "lan-dns".to_string(),
            severity: Severity::Medium,
            title: "NXDOMAIN behavior differs across resolvers".to_string(),
            description: format!(
                "Reference NXDOMAIN={nx_trust}, system NXDOMAIN={nx_system}"
            ),
            recommendation: "Investigate captive portals or DNS hijacking that synthesizes answers for non-existent names."
                .to_string(),
        });
    }
    if captive_code.is_some_and(|c| (300..400).contains(&c)) {
        findings.push(LanHygieneFinding {
            category: "lan-dns".to_string(),
            severity: Severity::Low,
            title: "HTTP probe returned redirect (possible captive portal)".to_string(),
            description: format!(
                "Connectivity check HTTP status {}",
                captive_code.unwrap_or(0)
            ),
            recommendation: "Join guest/captive networks only in isolated lab environments."
                .to_string(),
        });
    }
    findings
}

pub async fn run_dns_trust_check(opts: HygieneCheckOptions) -> Result<DnsTrustCheckResult> {
    let start = std::time::Instant::now();
    if opts.dry_run {
        return Ok(DnsTrustCheckResult {
            findings: Vec::new(),
            system_resolver_answer: None,
            reference_resolver_answer: None,
            duration_secs: 0,
        });
    }
    if crate::fixture_gate::lan_hygiene_fixture_active() {
        let f =
            parse_dns_trust_fixture(include_str!("../../tests/fixtures/wireless/dns-trust.txt"));
        let findings = analyze_dns_trust(
            f.system_a.as_deref(),
            f.trust_a.as_deref(),
            f.nx_system.as_deref().unwrap_or("ok"),
            f.nx_trust.as_deref().unwrap_or("ok"),
            f.captive.as_deref().and_then(|s| s.parse().ok()),
        );
        return Ok(DnsTrustCheckResult {
            findings,
            system_resolver_answer: f.system_a,
            reference_resolver_answer: f.trust_a,
            duration_secs: start.elapsed().as_secs(),
        });
    }
    let (system_a, trust_a, nx_system, nx_trust, captive) = dns_trust_live().await?;
    let findings = analyze_dns_trust(
        system_a.as_deref(),
        trust_a.as_deref(),
        &nx_system,
        &nx_trust,
        captive,
    );
    Ok(DnsTrustCheckResult {
        findings,
        system_resolver_answer: system_a,
        reference_resolver_answer: trust_a,
        duration_secs: start.elapsed().as_secs(),
    })
}

async fn dns_trust_live() -> Result<(Option<String>, Option<String>, String, String, Option<u16>)> {
    use hickory_resolver::config::{ResolverConfig, ResolverOpts};
    use hickory_resolver::TokioResolver;

    let probe = "eggsec-dns-trust.invalid.";
    let system = TokioResolver::builder_with_config(
        ResolverConfig::default(),
        hickory_resolver::net::runtime::TokioRuntimeProvider::default(),
    )
    .with_options(ResolverOpts::default())
    .build()
    .map_err(|e| EggsecError::Network(format!("system resolver init failed: {e}")))?;
    let system_a = resolve_a(&system, "example.com.").await;
    let trust_a = dig_a_record("8.8.8.8", "example.com").await;
    let nx_system = nxdomain_label(&system, probe).await;
    let nx_trust = dig_nxdomain_label("8.8.8.8", probe).await;
    let captive = probe_http_redirect().await;
    Ok((system_a, trust_a, nx_system, nx_trust, captive))
}

async fn resolve_a(resolver: &hickory_resolver::TokioResolver, name: &str) -> Option<String> {
    let response = resolver.lookup_ip(name).await.ok()?;
    let ip = response.iter().next()?.to_string();
    Some(ip)
}

async fn nxdomain_label(resolver: &hickory_resolver::TokioResolver, name: &str) -> String {
    match resolver.lookup_ip(name).await {
        Ok(_) => "ok".to_string(),
        Err(_) => "nxdomain".to_string(),
    }
}

async fn dig_a_record(server: &str, name: &str) -> Option<String> {
    use tokio::process::Command;
    let output = Command::new("dig")
        .args(["@", server, name, "A", "+short"])
        .output()
        .await
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .find(|l| !l.trim().is_empty())
        .map(|l| l.trim().to_string())
}

async fn dig_nxdomain_label(server: &str, name: &str) -> String {
    use tokio::process::Command;
    let output = Command::new("dig")
        .args(["@", server, name, "A", "+noall", "+answer"])
        .output()
        .await;
    match output {
        Ok(o) if o.status.success() && !o.stdout.is_empty() => "ok".to_string(),
        _ => "nxdomain".to_string(),
    }
}

async fn probe_http_redirect() -> Option<u16> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    let mut stream = TcpStream::connect("192.0.2.1:80").await.ok()?;
    let req = b"GET / HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\nConnection: close\r\n\r\n";
    stream.write_all(req).await.ok()?;
    let mut buf = [0u8; 128];
    let n = stream.read(&mut buf).await.ok()?;
    let head = std::str::from_utf8(&buf[..n]).ok()?;
    head.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dhcp_fixture_flags_rogue() {
        let offers = parse_dhcp_offers_fixture(include_str!(
            "../../tests/fixtures/wireless/dhcp-offers.txt"
        ));
        let findings = analyze_dhcp_offers(&offers);
        assert!(findings.iter().any(|f| f.title.contains("Multiple DHCP")));
    }

    #[test]
    fn dns_fixture_mismatch_is_clean() {
        let f =
            parse_dns_trust_fixture(include_str!("../../tests/fixtures/wireless/dns-trust.txt"));
        let findings = analyze_dns_trust(
            f.system_a.as_deref(),
            f.trust_a.as_deref(),
            "ok",
            "nxdomain",
            Some(302),
        );
        assert!(findings.iter().any(|f| f.category == "lan-dns"));
    }
}
