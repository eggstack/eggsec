import type { ReactNode } from "react";
import { CollapsibleJson } from "./CollapsibleJson";
import { PortRangeMap } from "./visual/PortRangeMap";
import { PortSweepGrid } from "./visual/PortSweepGrid";
import { ProtocolBars } from "./visual/ProtocolBars";
import { RssiBars } from "./visual/RssiBars";
import { WifiChannelSpectrum } from "./visual/WifiChannelSpectrum";

type OutcomeEnvelope = {
  kind?: string;
  summary?: string;
  payload?: Record<string, unknown>;
};

function extractEnvelope(result: unknown): OutcomeEnvelope | null {
  if (!result || typeof result !== "object") return null;
  const r = result as Record<string, unknown>;
  const outcome = r.outcome;
  if (!outcome || typeof outcome !== "object") return null;
  const o = outcome as Record<string, unknown>;
  if (o.Result && typeof o.Result === "object") {
    return o.Result as OutcomeEnvelope;
  }
  if (o.Text && typeof o.Text === "string") {
    return { kind: "text", summary: o.Text };
  }
  if ("kind" in o) return o as OutcomeEnvelope;
  return null;
}

export function formatResultSummary(result: unknown, failureReason: string | null): ReactNode {
  if (failureReason) {
    return (
      <div className="unavailable">
        <strong>Task failed</strong>
        <p>{failureReason}</p>
      </div>
    );
  }

  const r = result as Record<string, unknown> | undefined;
  const status = r?.status as string | undefined;
  if (status === "Failed" && !extractEnvelope(result)) {
    return (
      <div className="unavailable">
        <strong>Task failed</strong>
        <p>No outcome was returned. Check daemon logs or try again with lab fixtures enabled.</p>
      </div>
    );
  }

  const env = extractEnvelope(result);
  if (!env) {
    return <p className="muted">No structured result yet.</p>;
  }

  if (env.kind === "error") {
    return (
      <div className="unavailable">
        <strong>Error</strong>
        <p>{env.summary ?? "Operation reported an error."}</p>
      </div>
    );
  }

  if (env.kind === "port-scan" && env.payload) {
    const open = (env.payload.open_ports as Array<Record<string, unknown>>) ?? [];
    const mapRows = open.map((row) => ({
      port: Number(row.port),
      status: String(row.status ?? "unknown"),
    }));
    return (
      <div>
        <p>{env.summary}</p>
        <PortRangeMap ports={mapRows.filter((r) => !Number.isNaN(r.port))} />
        {open.length === 0 ? (
          <p className="muted">No open ports reported.</p>
        ) : (
          <table style={{ width: "100%", borderCollapse: "collapse", marginTop: "0.5rem" }}>
            <thead>
              <tr>
                <th align="left">Port</th>
                <th align="left">Service</th>
                <th align="left">Status</th>
              </tr>
            </thead>
            <tbody>
              {open.map((row) => (
                <tr key={String(row.port)}>
                  <td>{String(row.port)}</td>
                  <td>{String(row.service ?? "—")}</td>
                  <td>{String(row.status ?? "—")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    );
  }

  if (env.kind === "wireless" && env.payload) {
    const networks =
      (env.payload.networks as Array<{
        ssid?: string;
        channel?: number;
        signal_strength?: number;
      }>) ?? [];
    const mapped = networks
      .filter((n) => typeof n.channel === "number" && typeof n.signal_strength === "number")
      .map((n) => ({
        channel: n.channel as number,
        signal_strength: n.signal_strength as number,
      }));
    return (
      <div>
        <p>{env.summary}</p>
        <WifiChannelSpectrum networks={mapped} />
        {networks.length > 0 ? (
          <table style={{ width: "100%", borderCollapse: "collapse", marginTop: "0.75rem" }}>
            <thead>
              <tr>
                <th align="left">SSID</th>
                <th align="left">Channel</th>
                <th align="left">RSSI</th>
              </tr>
            </thead>
            <tbody>
              {networks.map((n, i) => (
                <tr key={`${n.ssid ?? i}-${n.channel}`}>
                  <td>{String(n.ssid ?? "—")}</td>
                  <td>{String(n.channel ?? "—")}</td>
                  <td>{n.signal_strength != null ? `${n.signal_strength} dBm` : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : null}
      </div>
    );
  }

  if (env.kind === "lan-scan" && env.payload) {
    const hosts =
      (env.payload.hosts as Array<{
        ip_address?: string;
        mac_address?: string | null;
        discovery?: string;
        open_ports?: Array<{
          port?: number;
          service?: string;
          banner?: string | null;
          product?: string | null;
        }>;
      }>) ?? [];
    const openPorts = hosts.flatMap((h) =>
      (h.open_ports ?? []).map((p) => Number(p.port)).filter((n) => !Number.isNaN(n)),
    );
    const serviceCounts: Record<string, number> = {};
    for (const h of hosts) {
      for (const p of h.open_ports ?? []) {
        const key = p.service ?? "unknown";
        serviceCounts[key] = (serviceCounts[key] ?? 0) + 1;
      }
    }
    return (
      <div>
        <p>{env.summary}</p>
        <PortSweepGrid
          openPorts={openPorts}
          caption={`Subnet: ${String(env.payload.subnet ?? "—")} · ${String(env.payload.hosts_alive ?? "—")} live host(s)`}
        />
        {Object.keys(serviceCounts).length > 0 ? (
          <ProtocolBars protocols={serviceCounts} />
        ) : null}
        {hosts.length === 0 ? (
          <p className="muted">No live hosts reported.</p>
        ) : (
          <table style={{ width: "100%", borderCollapse: "collapse", marginTop: "0.75rem" }}>
            <thead>
              <tr>
                <th align="left">Host</th>
                <th align="left">MAC</th>
                <th align="left">Discovery</th>
                <th align="left">Open ports</th>
              </tr>
            </thead>
            <tbody>
              {hosts.map((h) => (
                <tr key={h.ip_address}>
                  <td>{String(h.ip_address ?? "—")}</td>
                  <td>{String(h.mac_address ?? "—")}</td>
                  <td>{String(h.discovery ?? "—")}</td>
                  <td>
                    {(h.open_ports ?? [])
                      .map((p) => `${p.port}/${p.service ?? "?"}`)
                      .join(", ") || "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    );
  }

  if (env.kind === "lan-discover" && env.payload) {
    const devices =
      (env.payload.devices as Array<{
        ip_address?: string;
        mac_address?: string | null;
        device_kind?: string;
        friendly_name?: string | null;
        hostname?: string | null;
      }>) ?? [];
    const kindCounts: Record<string, number> = {};
    for (const d of devices) {
      const key = d.device_kind ?? "unknown";
      kindCounts[key] = (kindCounts[key] ?? 0) + 1;
    }
    return (
      <div>
        <p>{env.summary}</p>
        {Object.keys(kindCounts).length > 0 ? (
          <ProtocolBars protocols={kindCounts} title="Device kinds" />
        ) : null}
        {devices.length === 0 ? (
          <p className="muted">No LAN devices reported.</p>
        ) : (
          <table style={{ width: "100%", borderCollapse: "collapse", marginTop: "0.75rem" }}>
            <thead>
              <tr>
                <th align="left">IP</th>
                <th align="left">MAC</th>
                <th align="left">Kind</th>
                <th align="left">Label</th>
              </tr>
            </thead>
            <tbody>
              {devices.map((d) => (
                <tr key={d.ip_address}>
                  <td>{String(d.ip_address ?? "—")}</td>
                  <td>{String(d.mac_address ?? "—")}</td>
                  <td>{String(d.device_kind ?? "—")}</td>
                  <td>
                    {String(
                      d.friendly_name?.trim() ||
                        d.hostname?.trim() ||
                        "—",
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    );
  }

  if (env.kind === "ble-scan" && env.payload) {
    const devices =
      (env.payload.devices as Array<{ address?: string; name?: string | null; rssi?: number }>) ??
      [];
    const bars = devices.map((d) => ({
      label: d.name?.trim() ? d.name : (d.address ?? "device"),
      rssi: d.rssi,
    }));
    return (
      <div>
        <p>{env.summary}</p>
        <RssiBars title="BLE signal strength" devices={bars} />
        {devices.length > 0 ? (
          <ul className="muted" style={{ marginTop: "0.75rem", paddingLeft: "1.2rem" }}>
            {devices.map((d) => (
              <li key={d.address}>
                {d.address}
                {d.name ? ` · ${d.name}` : ""}
                {d.rssi != null ? ` · ${d.rssi} dBm` : ""}
              </li>
            ))}
          </ul>
        ) : null}
      </div>
    );
  }

  if (env.kind === "packet-capture" && env.payload) {
    const protocols = env.payload.protocols as Record<string, number> | undefined;
    return (
      <div>
        <p>{env.summary}</p>
        {protocols && Object.keys(protocols).length > 0 ? (
          <ProtocolBars protocols={protocols} />
        ) : (
          <p className="muted">Captured {String(env.payload.packets_captured ?? "—")} packet(s).</p>
        )}
      </div>
    );
  }

  if (env.kind === "waf" && env.payload) {
    const p = env.payload;
    const name = p.waf_name as string | null | undefined;
    return (
      <div>
        <p>{env.summary}</p>
        <ul className="muted" style={{ margin: "0.5rem 0 0", paddingLeft: "1.2rem" }}>
          <li>WAF name: {name ?? "—"}</li>
          <li>Confidence: {String(p.confidence ?? "—")}%</li>
          <li>HTTP status: {String(p.status_code ?? "—")}</li>
          {p.server_header != null && <li>Server: {String(p.server_header)}</li>}
          {(p.matched_patterns as string[] | undefined)?.length ? (
            <li>Matched patterns: {(p.matched_patterns as string[]).join(", ")}</li>
          ) : null}
        </ul>
      </div>
    );
  }

  return <p>{env.summary ?? `Result kind: ${env.kind ?? "unknown"}`}</p>;
}

export function ResultPanel(props: {
  result: unknown;
  failureReason: string | null;
}) {
  const status =
    props.result && typeof props.result === "object"
      ? String((props.result as { status?: string }).status ?? "")
      : "";

  return (
    <div className="card">
      <h3>Result</h3>
      {status && <p className="muted">Status: {status}</p>}
      <div className="result-summary">{formatResultSummary(props.result, props.failureReason)}</div>
      <CollapsibleJson
        label="Raw result JSON"
        data={props.result}
        emptyText="Submit a task to see results."
      />
    </div>
  );
}
