import type { ReactNode } from "react";
import { ConfidenceBar, ScoreGauge } from "./visual/ScoreGauge";
import { LatencyPercentiles } from "./visual/LatencyPercentiles";
import { PipelineStages } from "./visual/PipelineStages";
import { PacketTable } from "./visual/PacketTable";
import { PortSweepGrid } from "./visual/PortSweepGrid";
import { ProtocolBars } from "./visual/ProtocolBars";
import { SeverityBars } from "./visual/SeverityBars";

type Envelope = { kind?: string; summary?: string; payload?: Record<string, unknown> };

function table(
  headers: string[],
  rows: ReactNode[][],
): ReactNode {
  if (rows.length === 0) return <p className="muted">No rows reported.</p>;
  return (
    <table className="data-table">
      <thead>
        <tr>
          {headers.map((h) => (
            <th key={h} align="left">
              {h}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {rows.map((cells, i) => (
          <tr key={i}>
            {cells.map((c, j) => (
              <td key={j}>{c}</td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function severityCounts(payload: Record<string, unknown>, key: string): Record<string, number> {
  const raw = payload[key];
  if (!raw || typeof raw !== "object") return {};
  const out: Record<string, number> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    const n = Number(v);
    if (!Number.isNaN(n) && n > 0) out[k] = n;
  }
  return out;
}

function loadTestView(env: Envelope): ReactNode {
  const p = env.payload ?? {};
  const points =
    (p.latency_percentiles as Array<{ label?: string; ms?: number }> | undefined)?.map((x) => ({
      label: String(x.label ?? "?"),
      ms: Number(x.ms ?? 0),
    })) ?? [
      { label: "min", ms: Number(p.latency_min_ms ?? 0) },
      { label: "p50", ms: Number(p.latency_p50_ms ?? 0) },
      { label: "p90", ms: Number(p.latency_p90_ms ?? 0) },
      { label: "p95", ms: Number(p.latency_p95_ms ?? 0) },
      { label: "p99", ms: Number(p.latency_p99_ms ?? 0) },
      { label: "max", ms: Number(p.latency_max_ms ?? 0) },
    ];
  const statusCodes = severityCounts(p, "status_codes");
  return (
    <div>
      <p>{env.summary}</p>
      <p className="muted">
        {Number(p.successful_requests ?? 0)} ok / {Number(p.failed_requests ?? 0)} failed ·{" "}
        {Number(p.requests_per_second ?? 0).toFixed(2)} req/s
      </p>
      <LatencyPercentiles points={points} />
      {Object.keys(statusCodes).length > 0 ? (
        <ProtocolBars protocols={statusCodes} title="HTTP status codes" />
      ) : null}
    </div>
  );
}

function complianceView(env: Envelope): ReactNode {
  const p = env.payload ?? {};
  const score = Number(p.overall_score ?? 0);
  const findings =
    (p.findings as Array<Record<string, unknown>> | undefined) ?? [];
  const sev = severityCounts(p, "failed_severity_counts");
  const rows = findings.slice(0, 50).map((f) => [
    String(f.requirement_id ?? "—"),
    String(f.severity ?? "—"),
    String(f.status ?? "—"),
    String(f.description ?? "—").slice(0, 120),
  ]);
  return (
    <div>
      <p>{env.summary}</p>
      <ScoreGauge label="Compliance score" percent={score} />
      <p className="muted">
        Passed {String(p.passed ?? "—")} · Failed {String(p.failed ?? "—")} · Requirements{" "}
        {String(p.total_requirements ?? "—")}
      </p>
      <SeverityBars counts={sev} title="Failed findings by severity" />
      {findings.length > 0 ? table(["ID", "Severity", "Status", "Description"], rows) : null}
    </div>
  );
}

function pipelineView(env: Envelope): ReactNode {
  const p = env.payload ?? {};
  const stages =
    (p.stages as Array<Record<string, unknown>> | undefined)?.map((s) => ({
      stage: String(s.stage ?? ""),
      success: s.success as boolean | undefined,
      error: s.error as string | null | undefined,
      duration_ms: Number(s.duration_ms ?? 0),
    })) ?? [];
  return (
    <div>
      <p>{env.summary}</p>
      <p className="muted">
        Target {String(p.target ?? "—")} · {String(p.total_duration_ms ?? "—")} ms total
      </p>
      <PipelineStages stages={stages} />
    </div>
  );
}

function endpointView(env: Envelope): ReactNode {
  const p = env.payload ?? {};
  const hist = severityCounts(p, "status_histogram");
  const endpoints =
    (p.endpoints as Array<Record<string, unknown>> | undefined) ?? [];
  const rows = endpoints.slice(0, 100).map((e) => [
    String(e.path ?? "—"),
    String(e.status_code ?? "—"),
    e.content_length != null ? String(e.content_length) : "—",
    e.interesting ? "yes" : "—",
  ]);
  return (
    <div>
      <p>{env.summary}</p>
      {Object.keys(hist).length > 0 ? (
        <ProtocolBars protocols={hist} title="Status code distribution" />
      ) : null}
      {table(["Path", "Status", "Length", "Interesting"], rows)}
    </div>
  );
}

function fuzzView(env: Envelope): ReactNode {
  const p = env.payload ?? {};
  const sev = severityCounts(p, "severity_counts");
  const owasp = p.owasp_summary as Record<string, unknown> | undefined;
  const owaspBars: Record<string, number> = {};
  if (owasp) {
    for (const [k, v] of Object.entries(owasp)) {
      const n = Number(v);
      if (!Number.isNaN(n) && n > 0) owaspBars[k.replace(/_/g, " ")] = n;
    }
  }
  return (
    <div>
      <p>{env.summary}</p>
      <p className="muted">
        {String(p.findings ?? 0)} finding(s) · {String(p.total_payloads ?? 0)} payloads
      </p>
      <SeverityBars counts={sev} title="Finding severity" />
      {Object.keys(owaspBars).length > 0 ? (
        <ProtocolBars protocols={owaspBars} title="OWASP mapping" />
      ) : null}
    </div>
  );
}

function reconView(env: Envelope): ReactNode {
  const p = env.payload ?? {};
  const subs =
    (p.subdomain_hosts as Array<Record<string, unknown>> | undefined) ?? [];
  const subRows = subs.slice(0, 80).map((s) => [
    String(s.subdomain ?? "—"),
    Array.isArray(s.ip_addresses) ? (s.ip_addresses as string[]).join(", ") : "—",
  ]);
  return (
    <div>
      <p>{env.summary}</p>
      <p className="muted">
        {p.domain ? `Domain: ${String(p.domain)}` : null}
        {p.ip_address ? ` · IP: ${String(p.ip_address)}` : null}
      </p>
      {subs.length > 0 ? (
        <>
          <div className="visual-title" style={{ marginTop: "0.75rem" }}>
            Subdomains
          </div>
          {table(["Host", "Addresses"], subRows)}
        </>
      ) : (
        <p className="muted">Expand raw JSON for full recon sections.</p>
      )}
    </div>
  );
}

function dhcpView(env: Envelope): ReactNode {
  const p = env.payload ?? {};
  const offers =
    (p.offers as Array<Record<string, unknown>> | undefined) ?? [];
  const rows = offers.map((o) => [
    String(o.server_ip ?? "—"),
    String(o.offered_ip ?? "—"),
    String(o.gateway ?? "—"),
  ]);
  const findings =
    (p.findings as Array<Record<string, unknown>> | undefined) ?? [];
  return (
    <div>
      <p>{env.summary}</p>
      <SeverityBars counts={severityCounts(p, "severity_counts")} />
      {rows.length > 0 ? table(["DHCP server", "Offered IP", "Gateway"], rows) : null}
      {findings.length > 0 ? (
        <ul className="muted finding-list">
          {findings.map((f, i) => (
            <li key={i}>
              [{String(f.severity ?? "?")}] {String(f.title ?? "")}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

function dnsTrustView(env: Envelope): ReactNode {
  const p = env.payload ?? {};
  return (
    <div>
      <p>{env.summary}</p>
      <SeverityBars counts={severityCounts(p, "severity_counts")} />
      <dl className="dns-answers">
        <dt>System resolver</dt>
        <dd>{String(p.system_resolver_answer ?? "—")}</dd>
        <dt>Reference resolver</dt>
        <dd>{String(p.reference_resolver_answer ?? "—")}</dd>
      </dl>
    </div>
  );
}

function lanExposedView(env: Envelope): ReactNode {
  const p = env.payload ?? {};
  const ports = (p.open_ports as number[] | undefined) ?? [];
  const findings =
    (p.findings as Array<Record<string, unknown>> | undefined) ?? [];
  const rows = findings.slice(0, 100).map((f) => [
    String(f.host ?? "—"),
    String(f.port ?? "—"),
    String(f.service ?? "—"),
    String(f.severity ?? "—"),
  ]);
  return (
    <div>
      <p>{env.summary}</p>
      <PortSweepGrid
        openPorts={ports}
        caption={`Subnet ${String(p.subnet ?? "—")} · ${String(p.hosts_probed ?? "—")} host(s) probed`}
      />
      <SeverityBars counts={severityCounts(p, "severity_counts")} />
      {table(["Host", "Port", "Service", "Severity"], rows)}
    </div>
  );
}

function severityOnlyView(env: Envelope, key = "severity_counts"): ReactNode {
  const p = env.payload ?? {};
  return (
    <div>
      <p>{env.summary}</p>
      <SeverityBars counts={severityCounts(p, key)} />
    </div>
  );
}

function packetCaptureView(env: Envelope): ReactNode {
  const p = env.payload ?? {};
  const protocols = p.protocols as Record<string, number> | undefined;
  const packets =
    (p.packets as Array<Record<string, unknown>> | undefined)?.map((row) => ({
      index: row.index as number | undefined,
      summary: row.summary as string | undefined,
      size: row.size as number | undefined,
      protocol: row.protocol as string | undefined,
      hex_preview: row.hex_preview as string | undefined,
    })) ?? [];
  return (
    <div>
      <p>{env.summary}</p>
      {protocols && Object.keys(protocols).length > 0 ? (
        <ProtocolBars protocols={protocols} />
      ) : (
        <p className="muted">Captured {String(p.packets_captured ?? "—")} packet(s).</p>
      )}
      <PacketTable packets={packets} />
    </div>
  );
}

function wafView(env: Envelope): ReactNode {
  const p = env.payload ?? {};
  const confidence = Number(p.confidence ?? 0);
  return (
    <div>
      <p>{env.summary}</p>
      <ConfidenceBar confidence={confidence} />
      <ul className="muted" style={{ margin: "0.5rem 0 0", paddingLeft: "1.2rem" }}>
        <li>WAF name: {String(p.waf_name ?? "—")}</li>
        <li>HTTP status: {String(p.status_code ?? "—")}</li>
      </ul>
    </div>
  );
}

/** Rich rendering for envelope kinds beyond the original LAN/port set. */
export function formatRichEnvelope(env: Envelope): ReactNode | null {
  switch (env.kind) {
    case "load-test":
    case "stress-test":
      return env.payload ? loadTestView(env) : null;
    case "compliance":
      return env.payload ? complianceView(env) : null;
    case "pipeline":
      return env.payload ? pipelineView(env) : null;
    case "endpoint-scan":
      return env.payload ? endpointView(env) : null;
    case "fuzz":
      return env.payload ? fuzzView(env) : null;
    case "recon":
      return env.payload ? reconView(env) : null;
    case "dhcp-rogue-check":
      return env.payload ? dhcpView(env) : null;
    case "dns-trust-check":
      return env.payload ? dnsTrustView(env) : null;
    case "lan-exposed-services":
      return env.payload ? lanExposedView(env) : null;
    case "hunt":
    case "vuln":
    case "auth-test":
      return env.payload ? severityOnlyView(env) : null;
    case "packet-capture":
      return env.payload ? packetCaptureView(env) : null;
    case "waf":
      return env.payload ? wafView(env) : null;
    default:
      return null;
  }
}