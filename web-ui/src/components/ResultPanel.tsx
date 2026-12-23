import type { ReactNode } from "react";
import { CollapsibleJson } from "./CollapsibleJson";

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
    return (
      <div>
        <p>{env.summary}</p>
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
