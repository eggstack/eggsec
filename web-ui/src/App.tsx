import { useCallback, useEffect, useMemo, useState } from "react";
import {
  advertisedTaskKinds,
  cancelActive,
  cancelTask,
  createSession,
  declareClient,
  getCapabilities,
  getHealth,
  getSnapshot,
  getStoredClientId,
  getTaskResult,
  listSessions,
  setApiBase,
  submitTask,
  subscribeEvents,
  type DaemonMessage,
} from "./api/client";
import {
  buildTaskKind,
  OPERATIONS,
  type FormField,
  type OperationPage,
  type OperationVariant,
} from "./catalog/operations";

type Phase = "connect" | "app";

function emptyValues(fields: FormField[]): Record<string, string | boolean | number> {
  const v: Record<string, string | boolean | number> = {};
  for (const f of fields) {
    if (f.type === "boolean") v[f.key] = false;
    else v[f.key] = "";
  }
  return v;
}

export function App() {
  const [phase, setPhase] = useState<Phase>("connect");
  const [apiBase, setApiBaseInput] = useState("");
  const [connectError, setConnectError] = useState<string | null>(null);
  const [health, setHealth] = useState<DaemonMessage | null>(null);
  const [capabilities, setCapabilities] = useState<DaemonMessage | null>(null);
  const [clientId, setClientId] = useState<string | null>(getStoredClientId());
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [sessions, setSessions] = useState<unknown[]>([]);
  const [activeOp, setActiveOp] = useState("scan_ports");
  const [variantId, setVariantId] = useState<string>("");
  const [formValues, setFormValues] = useState<Record<string, string | boolean | number>>({});
  const [taskId, setTaskId] = useState<string | null>(null);
  const [progress, setProgress] = useState<string[]>([]);
  const [result, setResult] = useState<unknown>(null);
  const [runError, setRunError] = useState<string | null>(null);

  const caps = useMemo(
    () => (capabilities ? advertisedTaskKinds(capabilities) : new Set<string>()),
    [capabilities],
  );

  const operation = OPERATIONS.find((o) => o.id === activeOp) ?? OPERATIONS[0];
  const variant: OperationVariant | undefined =
    operation.variants.find((v) => v.id === variantId) ?? operation.variants[0];

  useEffect(() => {
    if (variant) {
      setFormValues(emptyValues(variant.fields));
      setVariantId(variant.id);
    }
  }, [operation.id, variant?.id]);

  const refreshSessions = useCallback(async (cid: string) => {
    const msg = await listSessions(cid);
    if (msg.type === "Sessions" && Array.isArray(msg.sessions)) {
      setSessions(msg.sessions);
    }
  }, []);

  const connect = async () => {
    setConnectError(null);
    const base =
      apiBase.trim() ||
      (import.meta.env.DEV ? window.location.origin : "http://127.0.0.1:9876");
    setApiBase(base);
    try {
      const h = await getHealth();
      setHealth(h);
      const c = await getCapabilities();
      setCapabilities(c);
      let cid = getStoredClientId();
      if (!cid) {
        cid = await declareClient();
      }
      setClientId(cid);
      const sess = await createSession(cid, "TuiManual");
      if (sess.type === "SessionCreated" && typeof sess.session_id === "string") {
        setSessionId(sess.session_id);
      } else if (typeof sess.session_id === "string") {
        setSessionId(sess.session_id);
      }
      await refreshSessions(cid);
      setPhase("app");
    } catch (e) {
      setConnectError(e instanceof Error ? e.message : String(e));
    }
  };

  useEffect(() => {
    if (phase !== "app" || !clientId || !sessionId) return;
    const ac = new AbortController();
    subscribeEvents(
      clientId,
      sessionId,
      (msg) => {
        if (msg.type === "RuntimeEvent") {
          const ev = msg.event as Record<string, unknown> | undefined;
          if (!ev) return;
          const t = ev.type ?? ev.kind;
          setProgress((p) => [...p.slice(-40), JSON.stringify(ev)]);
          if (
            t === "TaskCompleted" ||
            t === "TaskFailed" ||
            t === "TaskCancelled" ||
            t === "task_completed" ||
            t === "task_failed"
          ) {
            const tid = (ev.task_id ?? ev.taskId) as string | undefined;
            if (tid) {
              void getTaskResult(clientId, sessionId, tid).then(setResult);
            }
          }
        }
      },
      () => {},
      ac.signal,
    );
    const poll = setInterval(() => {
      void getSnapshot(clientId, sessionId).catch(() => {});
    }, 8000);
    return () => {
      ac.abort();
      clearInterval(poll);
    };
  }, [phase, clientId, sessionId]);

  const capabilityAvailable = (name: string) => caps.has(name);

  const runTask = async () => {
    if (!clientId || !sessionId || !variant) return;
    setRunError(null);
    setResult(null);
    setProgress([]);
    if (!capabilityAvailable(variant.capability)) {
      setRunError(`Daemon does not advertise capability "${variant.capability}".`);
      return;
    }
    const task_kind = buildTaskKind(variant, formValues);
    const resp = await submitTask(clientId, sessionId, task_kind);
    if (resp.type === "Error") {
      setRunError(String(resp.message ?? "submit failed"));
      return;
    }
    if (resp.type === "TaskSubmitted" && typeof resp.task_id === "string") {
      setTaskId(resp.task_id);
    } else if (typeof resp.task_id === "string") {
      setTaskId(resp.task_id);
    }
  };

  const onCancel = async () => {
    if (!clientId || !sessionId) return;
    if (taskId) {
      await cancelTask(clientId, sessionId, taskId);
    } else {
      await cancelActive(clientId, sessionId);
    }
  };

  const navByCategory = useMemo(() => {
    const map = new Map<string, OperationPage[]>();
    for (const op of OPERATIONS) {
      if (!map.has(op.category)) map.set(op.category, []);
      map.get(op.category)!.push(op);
    }
    return map;
  }, []);

  if (phase === "connect") {
    return (
      <div className="connect-screen card">
        <h2>Connect to Eggsec daemon</h2>
        <p className="muted">
          Loopback HTTP API (default <code>127.0.0.1:9876</code>). The TUI remains the canonical
          interface; this UI is a graphical client of the same daemon.
        </p>
        <label className="label" htmlFor="api-base">
          API base URL
        </label>
        <input
          id="api-base"
          placeholder="http://127.0.0.1:9876"
          value={apiBase}
          onChange={(e) => setApiBaseInput(e.target.value)}
        />
        {connectError && <p className="status-err">{connectError}</p>}
        <button type="button" className="btn" onClick={() => void connect()}>
          Connect &amp; create session
        </button>
      </div>
    );
  }

  return (
    <div className="app">
      <aside className="sidebar">
        <h1>Eggsec Web UI</h1>
        <p className="muted" style={{ padding: "0 0.5rem", fontSize: "0.8rem" }}>
          Session {sessionId?.slice(0, 8) ?? "—"}
        </p>
        {Array.from(navByCategory.entries()).map(([cat, ops]) => (
          <div key={cat} className="nav-group">
            <div className="nav-group-title">{cat}</div>
            {ops.map((op) => (
              <button
                key={op.id}
                type="button"
                className={`nav-btn${activeOp === op.id ? " active" : ""}`}
                onClick={() => setActiveOp(op.id)}
              >
                {op.title}
                {op.compileFeature && !capabilityAvailable(op.variants[0]?.capability ?? "") && (
                  <span className="badge warn">limited</span>
                )}
              </button>
            ))}
          </div>
        ))}
      </aside>
      <main className="main">
        <OperationView
          operation={operation}
          variant={variant}
          variantId={variantId}
          setVariantId={setVariantId}
          formValues={formValues}
          setFormValues={setFormValues}
          caps={caps}
          capabilityAvailable={capabilityAvailable}
          runTask={runTask}
          onCancel={onCancel}
          runError={runError}
          progress={progress}
          result={result}
          health={health}
          capabilities={capabilities}
          sessions={sessions}
          clientId={clientId}
          onNewSession={async () => {
            if (!clientId) return;
            const s = await createSession(clientId, "TuiManual");
            const sid =
              typeof s.session_id === "string"
                ? s.session_id
                : typeof (s as { session_id?: string }).session_id === "string"
                  ? (s as { session_id: string }).session_id
                  : null;
            if (sid) setSessionId(sid);
            await refreshSessions(clientId);
          }}
        />
      </main>
    </div>
  );
}

function OperationView(props: {
  operation: OperationPage;
  variant?: OperationVariant;
  variantId: string;
  setVariantId: (id: string) => void;
  formValues: Record<string, string | boolean | number>;
  setFormValues: (v: Record<string, string | boolean | number>) => void;
  caps: Set<string>;
  capabilityAvailable: (n: string) => boolean;
  runTask: () => Promise<void>;
  onCancel: () => Promise<void>;
  runError: string | null;
  progress: string[];
  result: unknown;
  health: DaemonMessage | null;
  capabilities: DaemonMessage | null;
  sessions: unknown[];
  clientId: string | null;
  onNewSession: () => Promise<void>;
}) {
  const {
    operation,
    variant,
    variantId,
    setVariantId,
    formValues,
    setFormValues,
    capabilityAvailable,
    runTask,
    onCancel,
    runError,
    progress,
    result,
    health,
    capabilities,
    sessions,
    onNewSession,
  } = props;

  if (operation.id === "dashboard") {
    return (
      <>
        <div className="card">
          <h2>Dashboard</h2>
          <p className="muted">Daemon health and open sessions.</p>
          <p>
            Health:{" "}
            <span className="status-ok">
              {String((health as { status?: string })?.status ?? "unknown")}
            </span>
          </p>
          <p className="muted">
            Protocol v{String((health as { protocol_version?: number })?.protocol_version ?? "?")}
          </p>
          <button type="button" className="btn secondary" onClick={() => void onNewSession()}>
            New session
          </button>
        </div>
        <div className="card">
          <h3>Sessions</h3>
          <pre className="log">{JSON.stringify(sessions, null, 2)}</pre>
        </div>
        <div className="card">
          <h3>Advertised capabilities</h3>
          <pre className="log">{JSON.stringify(capabilities, null, 2)}</pre>
        </div>
      </>
    );
  }

  if (operation.uiOnly) {
    return (
      <div className="card">
        <h2>{operation.title}</h2>
        <p className="muted">{operation.description}</p>
        <div className="unavailable">
          <strong>TUI-first surface</strong>
          <p>{operation.uiOnlyReason ?? "Use the TUI for this workflow."}</p>
        </div>
      </div>
    );
  }

  const variantOk = variant && capabilityAvailable(variant.capability);
  const compileHint = operation.compileFeature;

  return (
    <>
      <div className="card">
        <h2>{operation.title}</h2>
        <p className="muted">{operation.description}</p>

        {operation.variants.length > 1 && (
          <>
            <label className="label">Mode</label>
            <select
              value={variantId}
              onChange={(e) => setVariantId(e.target.value)}
            >
              {operation.variants.map((v) => (
                <option key={v.id} value={v.id}>
                  {v.label}
                </option>
              ))}
            </select>
          </>
        )}

        {!variantOk && variant && (
          <div className="unavailable">
            <strong>Unavailable on this daemon</strong>
            <p>
              Capability <code>{variant.capability}</code> is not advertised. The daemon may be
              running a conservative capability set or lacks <code>full-executor</code> / lab
              configuration.
            </p>
            {compileHint && (
              <p>
                Cargo feature for full builds: <code>{compileHint}</code> (see{" "}
                <code>eggsec doctor</code>).
              </p>
            )}
          </div>
        )}

        {variant &&
          variant.fields.map((field) => (
            <div key={field.key}>
              <label className="label" htmlFor={field.key}>
                {field.label}
                {field.required ? " *" : ""}
              </label>
              {field.type === "boolean" ? (
                <input
                  id={field.key}
                  type="checkbox"
                  checked={Boolean(formValues[field.key])}
                  onChange={(e) =>
                    setFormValues({ ...formValues, [field.key]: e.target.checked })
                  }
                />
              ) : field.type === "select" ? (
                <select
                  id={field.key}
                  value={String(formValues[field.key] ?? "")}
                  onChange={(e) =>
                    setFormValues({ ...formValues, [field.key]: e.target.value })
                  }
                >
                  <option value="">—</option>
                  {field.options?.map((o) => (
                    <option key={o.value} value={o.value}>
                      {o.label}
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  id={field.key}
                  type={field.type === "number" ? "number" : "text"}
                  placeholder={field.placeholder}
                  value={String(formValues[field.key] ?? "")}
                  onChange={(e) =>
                    setFormValues({
                      ...formValues,
                      [field.key]:
                        field.type === "number" ? e.target.value : e.target.value,
                    })
                  }
                />
              )}
            </div>
          ))}

        <div className="row">
          <button
            type="button"
            className="btn"
            disabled={!variantOk}
            onClick={() => void runTask()}
          >
            Run
          </button>
          <button type="button" className="btn danger secondary" onClick={() => void onCancel()}>
            Cancel active
          </button>
        </div>
        {runError && <p className="status-err">{runError}</p>}
      </div>

      <div className="card">
        <h3>Progress</h3>
        <pre className="log">{progress.length ? progress.join("\n") : "No events yet."}</pre>
      </div>

      <div className="card">
        <h3>Result</h3>
        <pre className="log">
          {result ? JSON.stringify(result, null, 2) : "Submit a task to see results."}
        </pre>
      </div>
    </>
  );
}