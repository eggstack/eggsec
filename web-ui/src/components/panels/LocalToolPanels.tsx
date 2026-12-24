import { useState } from "react";

export function ReportPanelView() {
  const [mode, setMode] = useState<"convert" | "trend" | "schedule">("convert");
  return (
    <>
      <div className="card">
        <h2>Report</h2>
        <p className="muted">
          Mirrors the TUI Report tab. Conversion and scheduling run in the engine process on the
          daemon host — use the CLI when the graphical client cannot read local scan files.
        </p>
        <label className="label" htmlFor="report-mode">
          Mode
        </label>
        <select
          id="report-mode"
          value={mode}
          onChange={(e) => setMode(e.target.value as typeof mode)}
        >
          <option value="convert">Convert</option>
          <option value="trend">Trend analysis</option>
          <option value="schedule">Schedule</option>
        </select>
        {mode === "convert" && (
          <>
            <label className="label">Input file (JSON)</label>
            <input type="text" placeholder="/path/to/scan.json" />
            <label className="label">Output file (optional)</label>
            <input type="text" placeholder="/path/to/report.html" />
            <label className="label">Output format</label>
            <select defaultValue="json">
              <option value="json">JSON</option>
              <option value="html">HTML</option>
              <option value="sarif">SARIF</option>
              <option value="markdown">Markdown</option>
            </select>
          </>
        )}
        {mode === "trend" && (
          <>
            <label className="label">Before scan file</label>
            <input type="text" />
            <label className="label">After scan file</label>
            <input type="text" />
          </>
        )}
        {mode === "schedule" && (
          <>
            <label className="label">Cron expression</label>
            <input type="text" placeholder="0 2 * * *" />
            <label className="label">Target URL</label>
            <input type="text" placeholder="https://example.com" />
          </>
        )}
        <p className="muted panel-cli-hint">
          CLI: <code>eggsec report convert --input …</code> (same flags as the TUI forms).
        </p>
      </div>
    </>
  );
}

export function ClusterPanelView() {
  const [mode, setMode] = useState<"worker" | "coordinator" | "status">("worker");
  return (
    <div className="card">
      <h2>Cluster</h2>
      <p className="muted">
        Distributed scanning uses separate worker and coordinator processes. The TUI Cluster tab
        shells these commands; start them from the CLI on the lab host.
      </p>
      <label className="label">Mode</label>
      <select value={mode} onChange={(e) => setMode(e.target.value as typeof mode)}>
        <option value="worker">Worker</option>
        <option value="coordinator">Coordinator</option>
        <option value="status">Status</option>
      </select>
      {mode === "worker" && (
        <>
          <label className="label">Coordinator address</label>
          <input type="text" defaultValue="localhost:9000" />
          <label className="label">Worker threads</label>
          <input type="number" defaultValue={4} />
        </>
      )}
      {mode === "coordinator" && (
        <>
          <label className="label">Port</label>
          <input type="text" defaultValue="9000" />
          <label className="label">Bind address</label>
          <input type="text" placeholder="0.0.0.0" />
        </>
      )}
      {mode === "status" && (
        <>
          <label className="label">Coordinator address</label>
          <input type="text" placeholder="localhost:9000" />
        </>
      )}
      <p className="muted panel-cli-hint">
        CLI: <code>eggsec cluster worker</code> / <code>eggsec cluster coordinator</code>
      </p>
    </div>
  );
}

export function ProxyPanelView() {
  const [view, setView] = useState<"list" | "health" | "test">("list");
  return (
    <div className="card">
      <h2>Proxy pool</h2>
      <p className="muted">
        Outbound proxy configuration and health checks run in the engine (not over the daemon HTTP
        API). Use this panel as a checklist; execute checks from the TUI Proxy tab or CLI on the
        daemon host.
      </p>
      <label className="label">View</label>
      <select value={view} onChange={(e) => setView(e.target.value as typeof view)}>
        <option value="list">List</option>
        <option value="health">Health check</option>
        <option value="test">Test</option>
      </select>
      <label className="label">Proxy file path</label>
      <input type="text" placeholder="~/.config/eggsec/proxies.json" />
      {view === "test" && (
        <>
          <label className="label">Proxy URL</label>
          <input type="text" placeholder="http://127.0.0.1:8080" />
        </>
      )}
      <p className="muted panel-cli-hint">
        Configure entries in your scope/config file; the TUI Proxy tab loads the same list.
      </p>
    </div>
  );
}