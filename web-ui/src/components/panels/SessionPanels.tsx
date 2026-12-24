import { useEffect, useState, type ReactNode } from "react";
import {
  getSnapshot,
  type DaemonMessage,
} from "../../api/client";
import { CollapsibleJson } from "../CollapsibleJson";
import {
  summarizeCapabilities,
  summarizeSessionsPayload,
} from "../../lib/eventSummaries";

type TaskRow = {
  task_id: string;
  kind?: string;
  status?: string;
  target?: string;
};

export function DashboardPanelView(props: {
  health: DaemonMessage | null;
  capabilities: DaemonMessage | null;
  sessions: unknown[];
  clientId: string | null;
  sessionId: string | null;
  onNewSession: () => Promise<void>;
  taskContexts: number;
  onJump: (opId: string) => void;
}) {
  const sessionSummary = summarizeSessionsPayload(props.sessions);
  const capSummary = summarizeCapabilities(props.capabilities);
  const [recentTasks, setRecentTasks] = useState<TaskRow[]>([]);

  useEffect(() => {
    if (!props.clientId || !props.sessionId) return;
    void getSnapshot(props.clientId, props.sessionId).then((snap) => {
      if (snap.type !== "Snapshot" || !snap.snapshot || typeof snap.snapshot !== "object") return;
      const s = snap.snapshot as Record<string, unknown>;
      const completed = Array.isArray(s.completed_tasks) ? s.completed_tasks : [];
      const active = Array.isArray(s.active_tasks) ? s.active_tasks : [];
      const rows: TaskRow[] = [...active, ...completed].slice(-12).map((t) => {
        const row = t as Record<string, unknown>;
        return {
          task_id: String(row.task_id ?? ""),
          kind: row.kind ? String(row.kind) : undefined,
          status: row.status ? String(row.status) : undefined,
          target: row.canonical_target ? String(row.canonical_target) : undefined,
        };
      });
      setRecentTasks(rows.filter((r) => r.task_id));
    });
  }, [props.clientId, props.sessionId, props.taskContexts]);

  return (
    <div className="dashboard-grid">
      <DashboardStatCard
        title="Daemon"
        value={String((props.health as { status?: string })?.status ?? "unknown")}
        detail={`Protocol v${String((props.health as { protocol_version?: number })?.protocol_version ?? "?")}`}
      />
      <DashboardStatCard
        title="Open sessions"
        value={String(sessionSummary.rows.length)}
        detail={sessionSummary.headline}
      />
      <DashboardStatCard
        title="Capabilities"
        value={String(capSummary.bullets.length)}
        detail={capSummary.headline}
      />
      <DashboardStatCard
        title="Tasks this attach"
        value={String(props.taskContexts)}
        detail="Contexts tracked in this browser tab"
      />
      <DashboardStatCard
        className="dashboard-wide"
        title="Quick start"
        value="Run"
        detail="Port scan and LAN discover are wired with the same task kinds as the TUI."
        actions={
          <>
            <button type="button" className="btn secondary" onClick={() => props.onJump("scan_ports")}>
              Scan ports
            </button>
            <button type="button" className="btn secondary" onClick={() => props.onJump("wireless")}>
              LAN discover
            </button>
            <button type="button" className="btn secondary" onClick={() => void props.onNewSession()}>
              New session
            </button>
          </>
        }
      />
      <div className="card dashboard-wide">
        <h3>Recent session tasks</h3>
        {recentTasks.length === 0 ? (
          <p className="muted">No tasks in the current session snapshot yet.</p>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>Task</th>
                <th>Kind</th>
                <th>Status</th>
                <th>Target</th>
              </tr>
            </thead>
            <tbody>
              {recentTasks.map((r) => (
                <tr key={r.task_id}>
                  <td>
                    <code>{r.task_id.slice(0, 8)}</code>
                  </td>
                  <td>{r.kind ?? "—"}</td>
                  <td>{r.status ?? "—"}</td>
                  <td className="muted">{r.target ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <CollapsibleJson label="Raw health" data={props.health} />
        <CollapsibleJson label="Raw capabilities" data={props.capabilities} />
      </div>
    </div>
  );
}

function DashboardStatCard(props: {
  title: string;
  value: string;
  detail: string;
  className?: string;
  actions?: ReactNode;
}) {
  return (
    <div className={`card dashboard-stat${props.className ? ` ${props.className}` : ""}`}>
      <div className="stat-label">{props.title}</div>
      <div className="stat-value">{props.value}</div>
      <p className="muted stat-detail">{props.detail}</p>
      {props.actions && <div className="row stat-actions">{props.actions}</div>}
    </div>
  );
}

export function HistoryPanelView(props: {
  clientId: string | null;
  sessionId: string | null;
  taskByContext: Record<string, { taskId: string | null; progress: string[] }>;
}) {
  const [snapshotTasks, setSnapshotTasks] = useState<TaskRow[]>([]);

  useEffect(() => {
    if (!props.clientId || !props.sessionId) return;
    void getSnapshot(props.clientId, props.sessionId).then((snap) => {
      if (snap.type !== "Snapshot" || !snap.snapshot) return;
      const s = snap.snapshot as Record<string, unknown>;
      const completed = Array.isArray(s.completed_tasks) ? s.completed_tasks : [];
      setSnapshotTasks(
        completed.map((t) => {
          const row = t as Record<string, unknown>;
          return {
            task_id: String(row.task_id ?? ""),
            kind: row.kind ? String(row.kind) : undefined,
            status: row.status ? String(row.status) : undefined,
            target: row.canonical_target ? String(row.canonical_target) : undefined,
          };
        }),
      );
    });
  }, [props.clientId, props.sessionId, props.taskByContext]);

  const local = Object.entries(props.taskByContext).filter(([, v]) => v.taskId);

  return (
    <>
      <div className="card">
        <h2>History</h2>
        <p className="muted">Completed tasks in the attached daemon session plus runs from this browser tab.</p>
        <h3>Session completed tasks</h3>
        {snapshotTasks.length === 0 ? (
          <p className="muted">None yet.</p>
        ) : (
          <table className="data-table">
            <tbody>
              {snapshotTasks.map((r) => (
                <tr key={r.task_id}>
                  <td>
                    <code>{r.task_id.slice(0, 8)}</code>
                  </td>
                  <td>{r.kind}</td>
                  <td>{r.status}</td>
                  <td>{r.target ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <h3>This tab</h3>
        <ul className="summary-list">
          {local.map(([ctx, v]) => (
            <li key={ctx}>
              <code>{ctx}</code> — task {v.taskId?.slice(0, 8)} ({v.progress.length} events)
            </li>
          ))}
        </ul>
      </div>
    </>
  );
}

export function SettingsPanelView(props: {
  clientId: string | null;
  sessionId: string | null;
  apiBase: string;
  capabilities: DaemonMessage | null;
}) {
  const capSummary = summarizeCapabilities(props.capabilities);
  return (
    <div className="card">
      <h2>Settings</h2>
      <p className="muted">
        Scope files and manual enforcement overrides stay on the TUI/CLI surfaces. This panel
        shows attach posture for the web GUI.
      </p>
      <dl className="settings-dl">
        <dt>API base</dt>
        <dd>
          <code>{props.apiBase || "(default)"}</code>
        </dd>
        <dt>Client id</dt>
        <dd>
          <code>{props.clientId?.slice(0, 12) ?? "—"}</code>
        </dd>
        <dt>Session id</dt>
        <dd>
          <code>{props.sessionId ?? "—"}</code>
        </dd>
        <dt>Runtime surface</dt>
        <dd>
          <code>TuiManual</code> (same posture as TUI daemon attach)
        </dd>
      </dl>
      <h3>Advertised capabilities</h3>
      <p>{capSummary.headline}</p>
      <ul className="summary-list">
        {capSummary.bullets.map((b) => (
          <li key={b}>{b}</li>
        ))}
      </ul>
      <CollapsibleJson label="Raw capabilities JSON" data={props.capabilities} />
    </div>
  );
}