#![allow(clippy::items_after_test_module)]

use crate::dispatch::types::{send_progress, TaskResult};
#[cfg(feature = "stress-testing")]
use std::net::SocketAddr;
use std::time::Duration;

#[cfg(all(feature = "packet-inspection", unix))]
const PACKET_CAPTURE_IDLE_TIMEOUT: Duration = Duration::from_secs(5);

pub async fn run_load_test(
    _target: String,
    _requests: u64,
    _concurrency: usize,
    _timeout: Duration,
    _progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    // Unscoped entry is retained for manual/legacy callers but fails closed:
    // load testing without an execution scope must not synthesize wildcard
    // authorization. Use `run_load_test_with_scope()` with the
    // `ApprovedExecution` scope snapshot.
    anyhow::bail!(
        "load-test execution scope is missing: use run_load_test_with_scope() with the \
         EnforcementContext scope snapshot (no wildcard default)"
    )
}

/// Run a scoped load test.
///
/// The parameter list mirrors the load-test request shape (target, request
/// options, pacing, progress sink, authorization scope) one-for-one on purpose:
/// these are distinct, independently-typed concerns and bundling them behind a
/// params struct here would obscure which values the scope-sensitive path
/// actually consumes. Kept as a scoped allow rather than a global one.
#[allow(clippy::too_many_arguments)]
pub async fn run_load_test_with_scope(
    target: String,
    method: String,
    body: Option<String>,
    headers: Vec<String>,
    requests: u64,
    concurrency: usize,
    timeout: Duration,
    progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
    scope: crate::config::Scope,
    transport_enforce_gates: bool,
) -> anyhow::Result<TaskResult> {
    use crate::loadtest::{LoadTestRunner, ProgressSink};

    let mut runner =
        LoadTestRunner::new_with_tui_mode(target.clone(), requests, concurrency, timeout, true)?
            .with_scope(scope.clone());
    runner.set_transport_enforce_gates(transport_enforce_gates);

    // `method`/`body`/`headers` arrive already normalized by
    // `LoadTestRequest::normalize()`; they are applied here because the
    // canonical path owns the request shape. Headers are in canonical
    // `Name:Value` form.
    runner.set_method(method);
    if let Some(body) = body {
        runner.set_body(body);
    }
    for header in headers {
        if let Some((name, value)) = header.split_once(':') {
            runner.add_header(name.to_string(), value.to_string());
        }
    }

    send_progress(&progress_tx, 0, requests).await;

    // Structured progress: forward executor events to the legacy
    // (completed, total) channel without blocking workers.
    struct ForwardSink {
        tx: tokio::sync::mpsc::Sender<(u64, u64)>,
    }
    impl ProgressSink for ForwardSink {
        fn on_event(&self, event: crate::loadtest::LoadTestEvent) {
            let (completed, total) = match event {
                crate::loadtest::LoadTestEvent::RequestCompleted { completed, total }
                | crate::loadtest::LoadTestEvent::Finished { completed, total } => {
                    (completed, total)
                }
            };
            if self.tx.try_send((completed, total)).is_err() {
                tracing::trace!("loadtest dispatch progress channel full/closed");
            }
        }
    }
    let sink = ForwardSink {
        tx: progress_tx.clone(),
    };

    let batches = requests / concurrency.max(1) as u64;
    let estimated_secs = batches * timeout.as_secs();
    let load_test_timeout = Duration::from_secs(estimated_secs.clamp(300, 3600));
    let transport = std::sync::Arc::new(eggsec_transport_eggfetch::EggfetchTransport::new(
        std::sync::Arc::new(eggsec_transport::SystemTransportResolver),
    ));
    let authority: std::sync::Arc<dyn eggsec_transport::NetworkAuthority> = std::sync::Arc::new(
        crate::policy_bridge::OwnedScopeAuthority::with_enforcement(scope, transport_enforce_gates),
    );
    let results = match tokio::time::timeout(
        load_test_timeout,
        runner.run_with(
            transport,
            authority,
            tokio_util::sync::CancellationToken::new(),
            &sink,
        ),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            tracing::error!("Load test failed: {}", e);
            return Err(anyhow::anyhow!("{}", e));
        }
        Err(_) => {
            tracing::error!("Load test timed out after {:?}", load_test_timeout);
            return Err(anyhow::anyhow!("Load test timed out after 300 seconds"));
        }
    };

    send_progress(&progress_tx, requests, requests).await;
    Ok(TaskResult::LoadTest(results))
}

#[cfg(feature = "stress-testing")]
pub async fn run_stress_test(
    target: String,
    stress_type: String,
    rate: u64,
    duration: u64,
    concurrency: usize,
    progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    use crate::stress::{StressConfig, StressTest, StressType};

    let stress_type = match stress_type.as_str() {
        "syn" => StressType::Syn,
        "udp" => StressType::Udp,
        "tcp" => StressType::Tcp,
        "icmp" => StressType::Icmp,
        _ => StressType::Http,
    };

    let (host, port) = parse_target_host_port(&target);

    let config = StressConfig {
        target: host,
        port,
        stress_type,
        rate_pps: rate,
        duration_secs: duration,
        concurrency,
        spoof_source: false,
        spoof_range: None,
        random_source_port: true,
        payload_size: 64,
        use_proxies: false,
        proxy_pool: None,
    };

    let test = StressTest::new(config)?;

    let stress_test_timeout = Duration::from_secs(600);
    let stats = match tokio::time::timeout(stress_test_timeout, test.run_non_interactive()).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            tracing::error!("Stress test failed: {}", e);
            return Err(anyhow::anyhow!("{}", e));
        }
        Err(_) => {
            tracing::error!("Stress test timed out after {:?}", stress_test_timeout);
            return Err(anyhow::anyhow!("Stress test timed out after 600 seconds"));
        }
    };

    send_progress(&progress_tx, duration, duration).await;
    Ok(TaskResult::StressTest {
        target: target.clone(),
        stats: stats.clone(),
    })
}

#[cfg(not(feature = "stress-testing"))]
pub async fn run_stress_test(
    _target: String,
    _stress_type: String,
    _rate: u64,
    _duration: u64,
    _concurrency: usize,
    _progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    anyhow::bail!("Stress testing not enabled. Compile with --features stress-testing");
}

#[cfg(all(feature = "packet-inspection", unix))]
pub async fn run_packet_capture(
    interface: String,
    filter: String,
    max_packets: usize,
    promiscuous: bool,
    output_file: Option<String>,
    progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    use crate::packet::capture::CaptureBuilder;
    use crate::packet::fixture;
    use pnet::datalink;

    if crate::fixture_gate::packet_capture_demo_active(&interface) {
        let packets = fixture::demo_packet_infos(max_packets);
        let captured = packets.len();
        send_progress(&progress_tx, captured as u64, max_packets as u64).await;
        return Ok(TaskResult::PacketCapture {
            packets_captured: captured,
            output_file,
            packets,
        });
    }

    if !crate::platform::capture_live_ready() {
        let report = crate::platform::capture_privilege_report();
        anyhow::bail!(
            "Capture privilege missing: {} — {}",
            report.detail,
            crate::platform::packet_capture_privilege_fix()
        );
    }

    let interfaces = datalink::interfaces();
    let iface = interfaces
        .into_iter()
        .find(|i| i.name == interface)
        .ok_or_else(|| anyhow::anyhow!("Interface not found: {}", interface))?;

    let mut builder = CaptureBuilder::new()
        .interface(iface.name.clone())
        .filter(filter)
        .promiscuous(promiscuous)
        .snapshot_len(65535)
        .timeout(std::time::Duration::from_secs(1))
        .max_packets(max_packets);

    if let Some(path) = output_file.clone() {
        builder = builder.save_to_file(path);
    }

    let capture = builder.build();

    let mut captured = 0;
    let mut packets: Vec<crate::packet::PacketInfo> = Vec::with_capacity(max_packets.min(256));
    send_progress(&progress_tx, 0, max_packets as u64).await;

    let mut capture = capture;
    let running = capture.running();
    let (pkt_tx, mut pkt_rx) = tokio::sync::mpsc::channel(100);
    let handle = tokio::spawn(async move {
        tokio::time::timeout(std::time::Duration::from_secs(300), capture.start(pkt_tx)).await
    });

    loop {
        tokio::select! {
            packet = pkt_rx.recv() => {
                match packet {
                    Some(packet) => {
                        captured += 1;
                        if packets.len() < max_packets {
                            packets.push(crate::packet::truncate_packet_info_for_transport(
                                packet,
                            ));
                        }
                        send_progress(&progress_tx, captured as u64, max_packets as u64).await;
                        if captured >= max_packets {
                            break;
                        }
                    }
                    None => break,
                }
            }
            _ = tokio::time::sleep(PACKET_CAPTURE_IDLE_TIMEOUT) => {
                tracing::warn!(
                    "Packet capture idle timeout - no packets received for {} seconds",
                    PACKET_CAPTURE_IDLE_TIMEOUT.as_secs()
                );
                running.store(false, std::sync::atomic::Ordering::SeqCst);
                break;
            }
        }
    }

    running.store(false, std::sync::atomic::Ordering::SeqCst);
    let abort_handle = handle.abort_handle();
    match tokio::time::timeout(Duration::from_secs(2), handle).await {
        Err(_elapsed) => {
            abort_handle.abort();
            tracing::warn!("Packet capture handle timed out after 2s");
        }
        Ok(Err(e)) => {
            if e.is_panic() {
                tracing::warn!("Packet capture task panicked: {:?}", e);
            } else {
                tracing::warn!("Packet capture task failed: {:?}", e);
            }
        }
        Ok(Ok(_)) => {
            tracing::debug!("Packet capture task completed successfully");
        }
    }

    send_progress(&progress_tx, captured as u64, max_packets as u64).await;

    Ok(TaskResult::PacketCapture {
        packets_captured: captured,
        output_file,
        packets,
    })
}

#[cfg(not(all(feature = "packet-inspection", unix)))]
pub async fn run_packet_capture(
    _interface: String,
    _filter: String,
    _max_packets: usize,
    _promiscuous: bool,
    _output_file: Option<String>,
    _progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    anyhow::bail!("Packet capture not available. Compile with --features packet-inspection");
}

#[cfg(all(feature = "stress-testing", unix))]
pub async fn run_packet_traceroute(
    target: String,
    max_hops: u8,
    progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    use crate::dispatch::types::TracerouteHopResult;
    use crate::packet::traceroute::{Traceroute, TracerouteConfig};
    let _socket_addr = tokio::net::lookup_host((target.as_str(), 80))
        .await
        .map_err(|e| anyhow::anyhow!("Invalid target: {}", e))?
        .next()
        .ok_or_else(|| anyhow::anyhow!("Could not resolve target"))?;

    let config = TracerouteConfig {
        target: target.clone(),
        max_hops,
        timeout: std::time::Duration::from_secs(3),
        max_retries: eggsec_core::constants::DEFAULT_MAX_RETRIES,
        first_ttl: 1,
        port: 33434,
        use_icmp: false,
        packet_size: 32,
        parallel_probes: true,
        resolve_names: true,
        max_concurrent_probes: 6,
    };

    send_progress(&progress_tx, 0, max_hops as u64).await;

    let traceroute = Traceroute::new(config);
    let result =
        match tokio::time::timeout(std::time::Duration::from_secs(60), traceroute.run()).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return Err(anyhow::anyhow!("Traceroute failed: {}", e)),
            Err(_) => return Err(anyhow::anyhow!("Traceroute timed out after 60s")),
        };

    let hops: Vec<TracerouteHopResult> = result
        .hops
        .iter()
        .map(|h| TracerouteHopResult {
            hop: h.hop,
            address: h.address.clone(),
            rtt_ms: h.rtt.map(|d| d.as_secs_f64() * 1000.0),
        })
        .collect();

    send_progress(&progress_tx, max_hops as u64, max_hops as u64).await;
    Ok(TaskResult::PacketTraceroute { hops })
}

#[cfg(not(all(feature = "stress-testing", unix)))]
pub async fn run_packet_traceroute(
    _target: String,
    _max_hops: u8,
    _progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    anyhow::bail!("Traceroute not available. Compile with --features stress-testing");
}

#[cfg(feature = "stress-testing")]
fn parse_target_host_port(target: &str) -> (String, u16) {
    if let Ok(addr) = target.parse::<SocketAddr>() {
        return (addr.ip().to_string(), addr.port());
    }

    if target.contains("]:") {
        if let Some((host_part, port_part)) = target.rsplit_once("]:") {
            let host = host_part.trim_start_matches('[').to_string();
            let port = port_part.parse().unwrap_or_else(|e| {
                tracing::warn!("Invalid port '{}', defaulting to 80: {}", port_part, e);
                80
            });
            return (host, port);
        }
    }

    if target.matches(':').count() == 1 {
        if let Some((host, port_part)) = target.split_once(':') {
            return (
                host.to_string(),
                port_part.parse().unwrap_or_else(|e| {
                    tracing::warn!("Invalid port '{}', defaulting to 80: {}", port_part, e);
                    80
                }),
            );
        }
    }

    (target.to_string(), 80)
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "stress-testing")]
    use super::parse_target_host_port;

    #[cfg(feature = "stress-testing")]
    #[test]
    fn parse_target_host_port_ipv4() {
        let (host, port) = parse_target_host_port("127.0.0.1:8443");
        assert_eq!(host, "127.0.0.1");
        assert_eq!(port, 8443);
    }

    #[cfg(feature = "stress-testing")]
    #[test]
    fn parse_target_host_port_hostname() {
        let (host, port) = parse_target_host_port("example.com:443");
        assert_eq!(host, "example.com");
        assert_eq!(port, 443);
    }

    #[cfg(feature = "stress-testing")]
    #[test]
    fn parse_target_host_port_ipv6_with_port() {
        let (host, port) = parse_target_host_port("[2001:db8::1]:8080");
        assert_eq!(host, "2001:db8::1");
        assert_eq!(port, 8080);
    }

    #[cfg(feature = "stress-testing")]
    #[test]
    fn parse_target_host_port_ipv6_without_port() {
        let (host, port) = parse_target_host_port("2001:db8::1");
        assert_eq!(host, "2001:db8::1");
        assert_eq!(port, 80);
    }
}

#[cfg(all(feature = "stress-testing", unix))]
pub async fn run_packet_send(
    target: String,
    port: u16,
    count: u32,
    packet_size: usize,
    progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    use std::time::Duration;

    tracing::warn!("Packet sending is a stub - raw socket implementation required for actual packet transmission");

    send_progress(&progress_tx, 0, count as u64).await;

    let mut sent = 0u32;
    let mut bytes = 0u64;

    for i in 0..count {
        tokio::time::sleep(Duration::from_millis(10)).await;
        sent += 1;
        bytes += packet_size as u64;
        send_progress(&progress_tx, sent as u64, count as u64).await;
        tracing::trace!("[STUB] Would send packet {} to {}:{}", i + 1, target, port);
    }

    Ok(TaskResult::PacketSend {
        packets_sent: sent,
        bytes_sent: bytes,
    })
}

#[cfg(not(all(feature = "stress-testing", unix)))]
pub async fn run_packet_send(
    _target: String,
    _port: u16,
    _count: u32,
    _packet_size: usize,
    _progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    anyhow::bail!("Packet send not available. Compile with --features stress-testing");
}
