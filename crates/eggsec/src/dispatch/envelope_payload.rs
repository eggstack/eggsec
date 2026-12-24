//! Structured JSON payloads for [`super::canonical_execution::task_result_envelope`].
//!
//! Web and other non-TUI clients consume these fields; keep bounded where payloads
//! can grow without bound (fuzz results, packet captures).

use super::types::TaskResult;
use rustc_hash::FxHashMap;

const MAX_FUZZ_RESULT_ROWS: usize = 100;
const MAX_PACKET_ROWS: usize = 200;
const MAX_ENDPOINT_ROWS: usize = 500;

fn to_value<T: serde::Serialize>(label: &str, value: &T) -> serde_json::Value {
    serde_json::to_value(value).unwrap_or_else(|e| {
        tracing::warn!("envelope payload serialize failed ({label}): {e}");
        serde_json::json!({})
    })
}

fn severity_counts_json(counts: FxHashMap<String, usize>) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    for (k, v) in counts {
        map.insert(k, serde_json::json!(v));
    }
    serde_json::Value::Object(map)
}

fn compliance_severity_counts(
    report: &crate::compliance::ComplianceReport,
) -> FxHashMap<String, usize> {
    let mut counts = FxHashMap::default();
    for f in &report.findings {
        if f.status == crate::compliance::ComplianceStatus::Fail {
            let key = f.severity.as_str().to_string();
            *counts.entry(key).or_default() += 1;
        }
    }
    counts
}

fn fuzz_severity_counts(session: &crate::fuzzer::engine::FuzzSession) -> FxHashMap<String, usize> {
    let mut counts = FxHashMap::default();
    for r in &session.results {
        let label = if r.is_redos_suspected {
            "critical"
        } else if !r.leaks_found.is_empty() {
            "high"
        } else if r.is_anomaly {
            "medium"
        } else if r.is_waf_blocked {
            "low"
        } else {
            continue;
        };
        *counts.entry(label.to_string()).or_default() += 1;
    }
    counts
}

/// Build the wire `payload` object for a completed task.
pub fn envelope_payload(result: &TaskResult) -> serde_json::Value {
    match result {
        TaskResult::LoadTest(r) => {
            let mut payload = to_value("load-test", r);
            if let serde_json::Value::Object(ref mut map) = payload {
                map.insert(
                    "latency_percentiles".to_string(),
                    serde_json::json!([
                        { "label": "min", "ms": r.latency_min_ms },
                        { "label": "p50", "ms": r.latency_p50_ms },
                        { "label": "p90", "ms": r.latency_p90_ms },
                        { "label": "p95", "ms": r.latency_p95_ms },
                        { "label": "p99", "ms": r.latency_p99_ms },
                        { "label": "max", "ms": r.latency_max_ms },
                    ]),
                );
            }
            payload
        }
        TaskResult::PortScan(r) => serde_json::json!({
            "host": r.host,
            "ports_scanned": r.ports_scanned,
            "total_open_ports": r.total_open_ports,
            "duration_ms": r.duration_ms,
            "open_ports": r.open_ports.iter().map(|p| serde_json::json!({
                "port": p.port,
                "service": p.service,
                "status": format!("{:?}", p.status),
            })).collect::<Vec<_>>(),
        }),
        TaskResult::EndpointScan(r) => {
            let rows: Vec<_> = r
                .results
                .iter()
                .take(MAX_ENDPOINT_ROWS)
                .map(|e| {
                    serde_json::json!({
                        "path": e.path,
                        "status_code": e.status_code,
                        "content_length": e.content_length,
                        "response_time_ms": e.response_time_ms,
                        "interesting": e.interesting,
                    })
                })
                .collect();
            let mut status_histogram = FxHashMap::default();
            for e in &r.results {
                let bucket = format!("{}", e.status_code);
                *status_histogram.entry(bucket).or_default() += 1;
            }
            serde_json::json!({
                "base_url": r.base_url,
                "endpoints_scanned": r.endpoints_scanned,
                "endpoints_found": r.endpoints_found,
                "interesting_findings": r.interesting_findings,
                "duration_ms": r.duration_ms,
                "status_histogram": severity_counts_json(status_histogram),
                "endpoints": rows,
            })
        }
        TaskResult::Fingerprint(r) => to_value("fingerprint", r),
        TaskResult::WafDetection(r) => serde_json::json!({
            "waf_name": r.waf_name,
            "confidence": r.confidence,
            "status_code": r.status_code,
            "server_header": r.server_header,
            "matched_headers": r.matched_headers,
            "matched_cookies": r.matched_cookies,
            "matched_patterns": r.matched_patterns,
            "request_error": r.request_error,
        }),
        TaskResult::Recon(r) => {
            let mut payload = to_value("recon", r);
            if let serde_json::Value::Object(ref mut map) = payload {
                if let Some(sub) = &r.subdomains {
                    let hosts: Vec<_> = sub
                        .subdomains
                        .iter()
                        .map(|s| {
                            serde_json::json!({
                                "subdomain": s.subdomain,
                                "ip_addresses": s.ip_addresses,
                            })
                        })
                        .collect();
                    map.insert("subdomain_hosts".to_string(), serde_json::json!(hosts));
                }
                if let Some(dns) = &r.dns_records {
                    map.insert("dns_table".to_string(), to_value("dns_table", dns));
                }
            }
            payload
        }
        TaskResult::Fuzz(r) => {
            let mut value = to_value("fuzz", r);
            let counts = fuzz_severity_counts(r);
            if let serde_json::Value::Object(ref mut map) = value {
                map.insert("severity_counts".to_string(), severity_counts_json(counts));
                if let Some(results) = map.get_mut("results") {
                    if let serde_json::Value::Array(arr) = results {
                        arr.truncate(MAX_FUZZ_RESULT_ROWS);
                    }
                }
            }
            value
        }
        TaskResult::GraphQl(r) => serde_json::json!({
            "target": r.target,
            "introspection_enabled": r.introspection_enabled,
            "depth_limit_bypassed": r.depth_limit_bypassed,
            "alias_overload_vulnerable": r.alias_overload_vulnerable,
            "injection_findings": r.injection_findings,
            "total_requests": r.total_requests,
            "errors": r.errors,
            "duration_ms": r.duration_ms,
        }),
        TaskResult::OAuth(r) => serde_json::json!({
            "target": r.target,
            "redirect_vulnerabilities": r.redirect_vulnerabilities,
            "scope_vulnerabilities": r.scope_vulnerabilities,
            "state_vulnerabilities": r.state_vulnerabilities,
            "grant_vulnerabilities": r.grant_vulnerabilities,
            "total_requests": r.total_requests,
            "errors": r.errors,
            "duration_ms": r.duration_ms,
        }),
        TaskResult::Auth(r) => {
            let mut counts = FxHashMap::default();
            for f in &r.findings {
                *counts.entry(f.severity.as_str().to_string()).or_default() += 1;
            }
            let mut payload = to_value("auth-test", r);
            if let serde_json::Value::Object(ref mut map) = payload {
                map.insert("severity_counts".to_string(), severity_counts_json(counts));
            }
            payload
        }
        TaskResult::Pipeline(r) => {
            let stages: Vec<_> = r
                .stage_results
                .iter()
                .map(|s| {
                    serde_json::json!({
                        "stage": s.stage.to_string(),
                        "success": s.success,
                        "error": s.error,
                        "duration_ms": s.duration_ms,
                    })
                })
                .collect();
            serde_json::json!({
                "target": r.target,
                "total_duration_ms": r.total_duration_ms,
                "stages": stages,
                "open_ports_count": r.open_ports.len(),
                "services_count": r.services.len(),
                "endpoints_count": r.endpoints.len(),
            })
        }
        TaskResult::PacketTraceroute { hops } => to_value("traceroute", hops),
        TaskResult::PacketCapture {
            packets_captured,
            output_file,
            ..
        } => packet_capture_payload(*packets_captured, output_file.clone(), result),
        TaskResult::PacketSend {
            packets_sent,
            bytes_sent,
        } => serde_json::json!({
            "packets_sent": packets_sent,
            "bytes_sent": bytes_sent,
        }),
        #[cfg(feature = "stress-testing")]
        TaskResult::StressTest { target, stats } => serde_json::json!({
            "target": target,
            "packets_sent": stats.packets_sent,
            "bytes_sent": stats.bytes_sent,
            "errors": stats.errors,
            "duration_ms": stats.duration_ms,
        }),
        #[cfg(feature = "nse")]
        TaskResult::Nse(r) => {
            let mut payload = serde_json::json!({
                "target": r.target,
                "script": r.script,
                "output": r.output,
                "errors": r.errors,
                "success": r.success,
            });
            if let Some(ref report) = r.report {
                if let Ok(report_json) = serde_json::to_value(report) {
                    if let Some(map) = payload.as_object_mut() {
                        map.insert("report".to_string(), report_json);
                    }
                }
            }
            payload
        }
        #[cfg(feature = "advanced-hunting")]
        TaskResult::Hunt(r) => {
            let mut counts = FxHashMap::default();
            for c in &r.attack_chains {
                *counts.entry(c.severity.as_str().to_string()).or_default() += 1;
            }
            for f in &r.business_logic {
                *counts.entry(f.severity.as_str().to_string()).or_default() += 1;
            }
            let mut payload = to_value("hunt", r);
            if let serde_json::Value::Object(ref mut map) = payload {
                map.insert("severity_counts".to_string(), severity_counts_json(counts));
            }
            payload
        }
        #[cfg(feature = "headless-browser")]
        TaskResult::Browser(r) => to_value("browser", r),
        #[cfg(feature = "compliance")]
        TaskResult::Compliance(r) => {
            let counts = compliance_severity_counts(r);
            let mut payload = to_value("compliance", r);
            if let serde_json::Value::Object(ref mut map) = payload {
                map.insert(
                    "failed_severity_counts".to_string(),
                    severity_counts_json(counts),
                );
            }
            payload
        }
        #[cfg(feature = "vuln-management")]
        TaskResult::Vuln(r) => {
            let mut counts = FxHashMap::default();
            for f in &r.prioritized_findings {
                *counts.entry(f.severity.as_str().to_string()).or_default() += 1;
            }
            let mut payload = to_value("vuln", r);
            if let serde_json::Value::Object(ref mut map) = payload {
                map.insert("severity_counts".to_string(), severity_counts_json(counts));
            }
            payload
        }
        #[cfg(feature = "wireless")]
        TaskResult::Wireless(r) => serde_json::json!({
            "interface": r.interface,
            "networks": r.networks.iter().map(|n| serde_json::json!({
                "ssid": n.ssid,
                "bssid": n.bssid,
                "channel": n.channel,
                "security": n.security_type.as_str(),
                "signal_strength": n.signal_strength,
            })).collect::<Vec<_>>(),
        }),
        #[cfg(feature = "wireless")]
        TaskResult::LanDiscover(r) => serde_json::json!({
            "source": r.source,
            "interface": r.interface,
            "depth": format!("{:?}", r.depth),
            "duration_secs": r.duration_secs,
            "devices": r.devices.iter().map(|d| serde_json::json!({
                "ip_address": d.ip_address,
                "mac_address": d.mac_address,
                "interface": d.interface,
                "state": d.state,
                "hostname": d.hostname,
                "device_kind": d.device_kind.as_str(),
                "friendly_name": d.friendly_name,
            })).collect::<Vec<_>>(),
        }),
        #[cfg(feature = "wireless")]
        TaskResult::BleScan(r) => serde_json::json!({
            "platform": r.platform,
            "devices": r.devices.iter().map(|d| serde_json::json!({
                "address": d.address,
                "name": d.name,
                "rssi": d.rssi,
            })).collect::<Vec<_>>(),
        }),
        #[cfg(feature = "wireless")]
        TaskResult::LanScan(r) => serde_json::json!({
            "subnet": r.subnet,
            "source": r.source,
            "hosts_probed": r.hosts_probed,
            "hosts_alive": r.hosts_alive,
            "duration_secs": r.duration_secs,
            "hosts": r.hosts.iter().map(|h| serde_json::json!({
                "ip_address": h.ip_address,
                "mac_address": h.mac_address,
                "discovery": h.discovery,
                "open_ports": h.open_ports.iter().map(|p| serde_json::json!({
                    "port": p.port,
                    "service": p.service,
                    "banner": p.banner,
                    "product": p.product,
                    "version": p.version,
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        }),
        #[cfg(feature = "wireless")]
        TaskResult::DhcpRogueCheck(r) => {
            let mut counts = FxHashMap::default();
            for f in &r.findings {
                *counts.entry(f.severity.as_str().to_string()).or_default() += 1;
            }
            serde_json::json!({
                "findings": r.findings,
                "offers": r.offers,
                "duration_secs": r.duration_secs,
                "severity_counts": severity_counts_json(counts),
            })
        }
        #[cfg(feature = "wireless")]
        TaskResult::DnsTrustCheck(r) => {
            let mut counts = FxHashMap::default();
            for f in &r.findings {
                *counts.entry(f.severity.as_str().to_string()).or_default() += 1;
            }
            serde_json::json!({
                "findings": r.findings,
                "system_resolver_answer": r.system_resolver_answer,
                "reference_resolver_answer": r.reference_resolver_answer,
                "duration_secs": r.duration_secs,
                "severity_counts": severity_counts_json(counts),
            })
        }
        #[cfg(feature = "wireless")]
        TaskResult::LanExposedServices(r) => {
            let mut counts = FxHashMap::default();
            let mut open_ports: Vec<u16> = Vec::new();
            for f in &r.findings {
                *counts.entry(f.severity.as_str().to_string()).or_default() += 1;
                open_ports.push(f.port);
            }
            serde_json::json!({
                "subnet": r.subnet,
                "hosts_probed": r.hosts_probed,
                "findings": r.findings,
                "duration_secs": r.duration_secs,
                "severity_counts": severity_counts_json(counts),
                "open_ports": open_ports,
            })
        }
        _ => serde_json::json!({}),
    }
}

pub fn packet_capture_payload(
    packets_captured: usize,
    output_file: Option<String>,
    result: &TaskResult,
) -> serde_json::Value {
    #[cfg(feature = "packet-inspection")]
    {
        let mut protocols: FxHashMap<String, usize> = FxHashMap::default();
        let mut packets_json = Vec::new();
        if let TaskResult::PacketCapture { packets, .. } = result {
            for (idx, pkt) in packets.iter().take(MAX_PACKET_ROWS).enumerate() {
                let name = pkt
                    .ip
                    .as_ref()
                    .map(|ip| ip.protocol_name.as_str())
                    .unwrap_or("L2");
                *protocols.entry(name.to_string()).or_default() += 1;
                let hex_preview: String = pkt.hex_dump.chars().take(96).collect();
                packets_json.push(serde_json::json!({
                    "index": idx,
                    "summary": pkt.summary(),
                    "size": pkt.raw_size,
                    "protocol": name,
                    "hex_preview": hex_preview,
                }));
            }
        }
        let proto_json: serde_json::Map<String, serde_json::Value> = protocols
            .into_iter()
            .map(|(k, v)| (k, serde_json::json!(v)))
            .collect();
        serde_json::json!({
            "packets_captured": packets_captured,
            "output_file": output_file,
            "protocols": proto_json,
            "packets": packets_json,
        })
    }
    #[cfg(not(feature = "packet-inspection"))]
    {
        let _ = result;
        serde_json::json!({
            "packets_captured": packets_captured,
            "output_file": output_file,
        })
    }
}
