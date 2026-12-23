import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  advertisedTaskKinds,
  cancelActive,
  cancelTask,
  createSession,
  declareClient,
  getCapabilities,
  getHealth,
  getStoredClientId,
  resolveTaskResult,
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
import { CollapsibleJson } from "./components/CollapsibleJson";
import { CommandPalette, type PaletteCommand } from "./components/CommandPalette";
import { ResultPanel } from "./components/ResultPanel";
import { useGlobalKeybindings } from "./hooks/useGlobalKeybindings";
import {
  summarizeCapabilities,
  summarizeProgressLines,
  summarizeSessionsPayload,
} from "./lib/eventSummaries";
import { isTaskRunning, taskPillLabel, type TabTaskState } from "./lib/taskState";
import { EGGSEC_WEB_KEYBINDINGS } from "./theme/keybindings";
import { useTheme } from "./theme/ThemeProvider";

type Phase = "connect" | "app";

function emptyValues(fields: FormField[]): Record<string, string | boolean | number> {
  const v: Record<string, string | boolean | number> = {};
  for (const f of fields) {
    if (f.defaultValue !== undefined) v[f.key] = f.defaultValue;
    else if (f.type === "boolean") v[f.key] = false;
    else if (f.type === "select" && f.options?.length) v[f.key] = f.options[0].value;
    else v[f.key] = "";
  }
  return v;
}

const EMPTY_TAB_TASK: TabTaskState = {
  taskId: null,
  progress: [],
  result: null,
  failureReason: null,
  runError: null,
};

function contextKey(operationId: string, variantId: string) {
  return `${operationId}::${variantId}`;
}

export function App() {
  const { themes, theme, setThemeId, cycleTheme } = useTheme();
  const [paletteOpen, setPaletteOpen] = useState(false);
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
  const [taskByContext, setTaskByContext] = useState<Record<string, TabTaskState>>({});
  const taskContextById = useRef<Map<string, string>>(new Map());
  const pendingTaskContext = useRef<string | null>(null);

  const caps = useMemo(
    () => (capabilities ? advertisedTaskKinds(capabilities) : new Set<string>()),
    [capabilities],
  );

  const operation = OPERATIONS.find((o) => o.id === activeOp) ?? OPERATIONS[0];
  const variant: OperationVariant | undefined =
    operation.variants.find((v) => v.id === variantId) ?? operation.variants[0];

  const activeContext =
    variant && operation.variants.length > 0
      ? contextKey(operation.id, variant.id)
      : contextKey(operation.id, "none");

  const tabTask = taskByContext[activeContext] ?? EMPTY_TAB_TASK;

  const patchTabTask = useCallback((ctx: string, patch: Partial<TabTaskState>) => {
    setTaskByContext((prev) => ({
      ...prev,
      [ctx]: { ...(prev[ctx] ?? EMPTY_TAB_TASK), ...patch },
    }));
  }, []);

  const appendProgress = useCallback((ctx: string, line: string) => {
    setTaskByContext((prev) => {
      const cur = prev[ctx] ?? EMPTY_TAB_TASK;
      return {
        ...prev,
        [ctx]: { ...cur, progress: [...cur.progress.slice(-39), line] },
      };
    });
  }, []);

  useEffect(() => {
    if (variant) {
      if (!variantId) setVariantId(variant.id);
      setFormValues(emptyValues(variant.fields));
    }
  }, [operation.id, variant?.id, variantId]);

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
        if (msg.type !== "RuntimeEvent") return;
        const ev = msg.event as Record<string, unknown> | undefined;
        if (!ev) return;
        const tid = (ev.task_id ?? ev.taskId) as string | undefined;
        if (!tid) return;
        let ctx = taskContextById.current.get(tid);
        if (!ctx && pendingTaskContext.current) {
          ctx = pendingTaskContext.current;
          taskContextById.current.set(tid, ctx);
        }
        if (!ctx) return;
        const t = ev.type ?? ev.kind;
        const line = JSON.stringify(ev);
        if (t === "TaskFailed") {
          const err = ev.error as { message?: string } | undefined;
          appendProgress(ctx, line);
          patchTabTask(ctx, { failureReason: err?.message ?? "Task failed" });
          void resolveTaskResult(clientId, sessionId, tid).then(({ result, failureReason }) => {
            patchTabTask(ctx, { result, failureReason });
          });
          return;
        }
        if (t === "TaskProgress" || t === "TaskLog" || t === "TaskStarted") {
          appendProgress(ctx, line);
          return;
        }
        if (t === "TaskCompleted" || t === "TaskCancelled") {
          appendProgress(ctx, line);
          void resolveTaskResult(clientId, sessionId, tid).then(({ result, failureReason }) => {
            patchTabTask(ctx, { result, failureReason });
          });
        }
      },
      () => {},
      ac.signal,
    );
    return () => ac.abort();
  }, [phase, clientId, sessionId, patchTabTask, appendProgress]);

  const capabilityAvailable = (name: string) => caps.has(name);

  const runTask = async () => {
    if (!clientId || !sessionId || !variant) return;
    const ctx = activeContext;
    patchTabTask(ctx, {
      runError: null,
      result: null,
      failureReason: null,
      progress: [],
      taskId: null,
    });
    if (!capabilityAvailable(variant.capability)) {
      patchTabTask(ctx, {
        runError: `Daemon does not advertise capability "${variant.capability}".`,
      });
      return;
    }
    let task_kind: ReturnType<typeof buildTaskKind>;
    try {
      task_kind = buildTaskKind(variant, formValues);
    } catch (e) {
      patchTabTask(ctx, {
        runError: e instanceof Error ? e.message : String(e),
      });
      return;
    }
    pendingTaskContext.current = ctx;
    let tid: string | null = null;
    try {
      const resp = await submitTask(clientId, sessionId, task_kind);
      if (resp.type === "Error") {
        patchTabTask(ctx, { runError: String(resp.message ?? "submit failed") });
        return;
      }
      tid =
        typeof resp.task_id === "string"
          ? resp.task_id
          : resp.type === "TaskSubmitted" && typeof resp.task_id === "string"
            ? resp.task_id
            : null;
    } finally {
      pendingTaskContext.current = null;
    }
    if (tid) {
      taskContextById.current.set(tid, ctx);
      patchTabTask(ctx, { taskId: tid });
      void resolveTaskResult(clientId, sessionId, tid).then(({ result, failureReason }) => {
        patchTabTask(ctx, { result, failureReason });
      });
    }
  };

  const onCancel = async () => {
    if (!clientId || !sessionId) return;
    const tid = tabTask.taskId;
    if (tid) {
      await cancelTask(clientId, sessionId, tid);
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

  const paletteCommands = useMemo((): PaletteCommand[] => {
    const nav: PaletteCommand[] = OPERATIONS.map((op) => ({
      id: `nav:${op.id}`,
      title: op.title,
      subtitle: op.category,
      group: "Go to",
      keywords: `${op.id} ${op.description ?? ""}`,
      run: () => setActiveOp(op.id),
    }));
    const themeCmds: PaletteCommand[] = themes.map((t) => ({
      id: `theme:${t.id}`,
      title: t.displayName,
      subtitle: t.mode === "dark" ? "Dark" : "Light",
      group: "Theme",
      keywords: t.id,
      run: () => setThemeId(t.id),
    }));
    const misc: PaletteCommand[] = [
      {
        id: "session:new",
        title: "New session",
        group: "Session",
        run: async () => {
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
        },
      },
      {
        id: "task:cancel",
        title: "Cancel active task",
        group: "Task",
        run: () => void onCancel(),
      },
      {
        id: "theme:cycle",
        title: "Cycle theme",
        subtitle: theme.displayName,
        group: "Theme",
        run: () => cycleTheme(1),
      },
    ];
    return [...nav, ...themeCmds, ...misc];
  }, [themes, theme.displayName, setThemeId, cycleTheme, clientId, refreshSessions]);

  useGlobalKeybindings({
    paletteOpen,
    onClosePalette: () => setPaletteOpen(false),
    onCommandPalette: () => setPaletteOpen(true),
    onThemeCycle: () => cycleTheme(1),
    onThemePicker: () => setPaletteOpen(true),
    onCancelTask: () => {
      if (tabTask.taskId) void onCancel();
    },
  });

  const taskLabel = taskPillLabel(tabTask);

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
      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        commands={paletteCommands}
      />
      <aside className="sidebar">
        <h1>Eggsec Web UI</h1>
        <p className="muted" style={{ padding: "0 0.5rem", fontSize: "0.8rem" }}>
          Session {sessionId?.slice(0, 8) ?? "—"}
        </p>
        <div className="theme-select" style={{ padding: "0 0.5rem 0.75rem" }}>
          <label className="label" htmlFor="theme-picker">
            Theme
          </label>
          <select
            id="theme-picker"
            value={theme.id}
            onChange={(e) => setThemeId(e.target.value)}
            title={EGGSEC_WEB_KEYBINDINGS.themeCycle.label}
          >
            {themes.map((t) => (
              <option key={t.id} value={t.id}>
                {t.displayName}
              </option>
            ))}
          </select>
        </div>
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
        <div className="kbd-hints">
          <div>
            <kbd>Ctrl</kbd>+<kbd>P</kbd> palette
          </div>
          <div>
            <kbd>Ctrl</kbd>+<kbd>T</kbd> cycle theme
          </div>
          <div>
            <kbd>Esc</kbd> cancel task (when idle focus)
          </div>
        </div>
      </aside>
      <main className="main-column">
        <header className="chrome-bar">
          <span>
            <strong>{operation.title}</strong>
          </span>
          <span className={`task-pill ${taskLabel}`}>
            Task {taskLabel}
            {tabTask.taskId ? ` · ${tabTask.taskId.slice(0, 8)}` : ""}
          </span>
        </header>
        <div className="main">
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
          tabTask={tabTask}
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
        </div>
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
  tabTask: TabTaskState;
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
    tabTask,
    health,
    capabilities,
    sessions,
    onNewSession,
  } = props;

  if (operation.id === "dashboard") {
    const sessionSummary = summarizeSessionsPayload(sessions);
    const capSummary = summarizeCapabilities(capabilities);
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
          <CollapsibleJson label="Raw health JSON" data={health} />
        </div>
        <div className="card">
          <h3>Sessions</h3>
          <p>{sessionSummary.headline}</p>
          {sessionSummary.rows.length > 0 && (
            <ul className="summary-list">
              {sessionSummary.rows.map((row) => (
                <li key={row.label}>
                  <code>{row.label}</code> — {row.value}
                </li>
              ))}
            </ul>
          )}
          <CollapsibleJson label="Raw sessions JSON" data={sessions} />
        </div>
        <div className="card">
          <h3>Advertised capabilities</h3>
          <p>{capSummary.headline}</p>
          {capSummary.bullets.length > 0 && (
            <ul className="summary-list">
              {capSummary.bullets.map((b) => (
                <li key={b}>{b}</li>
              ))}
            </ul>
          )}
          <CollapsibleJson label="Raw capabilities JSON" data={capabilities} />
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
                  value={String(
                    formValues[field.key] ??
                      field.options?.[0]?.value ??
                      "",
                  )}
                  onChange={(e) =>
                    setFormValues({ ...formValues, [field.key]: e.target.value })
                  }
                >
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
            disabled={!variantOk || isTaskRunning(tabTask)}
            onClick={() => void runTask()}
          >
            Run
          </button>
          {isTaskRunning(tabTask) && (
            <button type="button" className="btn danger secondary" onClick={() => void onCancel()}>
              Cancel active
            </button>
          )}
        </div>
        {tabTask.runError && <p className="status-err">{tabTask.runError}</p>}
      </div>

      <div className="card">
        <h3>Progress</h3>
        {(() => {
          const summary = summarizeProgressLines(tabTask.progress);
          return (
            <>
              <p className="progress-headline">{summary.headline}</p>
              {summary.detail && <p className="muted">{summary.detail}</p>}
              <p className="muted" style={{ fontSize: "0.85rem" }}>
                {summary.eventCount} event{summary.eventCount === 1 ? "" : "s"} in stream
              </p>
              <CollapsibleJson label="Raw progress events" data={tabTask.progress} emptyText="No events yet." />
            </>
          );
        })()}
      </div>

      <ResultPanel result={tabTask.result} failureReason={tabTask.failureReason} />
    </>
  );
}