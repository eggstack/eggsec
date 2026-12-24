import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  advertisedTaskKinds,
  cancelActive,
  cancelTask,
  createSession,
  declareClient,
  getApiBase,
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
import { isOperationNavVisible } from "./catalog/featurePolicy";
import {
  buildTaskKind,
  OPERATIONS,
  type FormField,
  type OperationPage,
  type OperationVariant,
} from "./catalog/operations";
import { CollapsibleJson } from "./components/CollapsibleJson";
import { CommandPalette, type PaletteCommand } from "./components/CommandPalette";
import { HelpOverlay } from "./components/HelpOverlay";
import {
  ClusterPanelView,
  ProxyPanelView,
  ReportPanelView,
} from "./components/panels/LocalToolPanels";
import {
  DashboardPanelView,
  HistoryPanelView,
  SettingsPanelView,
} from "./components/panels/SessionPanels";
import { ResultPanel } from "./components/ResultPanel";
import { Sidebar } from "./components/Sidebar";
import { useGlobalKeybindings } from "./hooks/useGlobalKeybindings";
import { useSidebarLayout } from "./hooks/useSidebarLayout";
import { summarizeProgressLines } from "./lib/eventSummaries";
import { isTaskRunning, taskPillLabel, type TabTaskState } from "./lib/taskState";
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
  const [helpOpen, setHelpOpen] = useState(false);
  const [phase, setPhase] = useState<Phase>("connect");
  const mainScrollRef = useRef<HTMLDivElement>(null);
  const { width: sidebarWidth, collapsed: sidebarCollapsed, toggleCollapsed, beginResize } =
    useSidebarLayout();
  const [apiBase, setApiBaseInput] = useState("");
  const [connectError, setConnectError] = useState<string | null>(null);
  const [health, setHealth] = useState<DaemonMessage | null>(null);
  const [capabilities, setCapabilities] = useState<DaemonMessage | null>(null);
  const [clientId, setClientId] = useState<string | null>(getStoredClientId());
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [sessions, setSessions] = useState<unknown[]>([]);
  const [activeOp, setActiveOp] = useState("dashboard");
  const [variantId, setVariantId] = useState<string>("");
  const [formValues, setFormValues] = useState<Record<string, string | boolean | number>>({});
  const [taskByContext, setTaskByContext] = useState<Record<string, TabTaskState>>({});
  const taskContextById = useRef<Map<string, string>>(new Map());
  const pendingTaskContext = useRef<string | null>(null);

  const caps = useMemo(
    () => (capabilities ? advertisedTaskKinds(capabilities) : new Set<string>()),
    [capabilities],
  );

  const visibleOperations = useMemo(
    () => OPERATIONS.filter(isOperationNavVisible),
    [],
  );

  const operation =
    visibleOperations.find((o) => o.id === activeOp) ??
    visibleOperations[0] ??
    OPERATIONS[0];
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
    setVariantId("");
  }, [operation.id]);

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
    for (const op of visibleOperations) {
      if (!map.has(op.category)) map.set(op.category, []);
      map.get(op.category)!.push(op);
    }
    return map;
  }, [visibleOperations]);

  const scrollMainBy = useCallback((delta: number) => {
    const el = mainScrollRef.current;
    if (!el) return;
    el.scrollBy({ top: delta, behavior: "smooth" });
  }, []);

  const setMainScroll = useCallback((top: number) => {
    const el = mainScrollRef.current;
    if (!el) return;
    el.scrollTo({ top, behavior: "smooth" });
  }, []);

  const stepVisibleOp = useCallback(
    (dir: 1 | -1) => {
      const idx = visibleOperations.findIndex((o) => o.id === operation.id);
      if (idx < 0) return;
      const next = visibleOperations[(idx + dir + visibleOperations.length) % visibleOperations.length];
      setActiveOp(next.id);
    },
    [visibleOperations, operation.id],
  );

  const paletteCommands = useMemo((): PaletteCommand[] => {
    const nav: PaletteCommand[] = visibleOperations.map((op) => ({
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
  }, [
    visibleOperations,
    themes,
    theme.displayName,
    setThemeId,
    cycleTheme,
    clientId,
    refreshSessions,
  ]);

  useGlobalKeybindings({
    paletteOpen,
    helpOpen,
    onClosePalette: () => setPaletteOpen(false),
    onCloseHelp: () => setHelpOpen(false),
    onCommandPalette: () => setPaletteOpen(true),
    onThemeCycle: () => cycleTheme(1),
    onThemePicker: () => setPaletteOpen(true),
    onToggleSidebar: toggleCollapsed,
    onHelp: () => setHelpOpen(true),
    onNextTab: () => stepVisibleOp(1),
    onPrevTab: () => stepVisibleOp(-1),
    onPageUp: () => scrollMainBy(-(mainScrollRef.current?.clientHeight ?? 480) * 0.85),
    onPageDown: () => scrollMainBy((mainScrollRef.current?.clientHeight ?? 480) * 0.85),
    onScrollTop: () => setMainScroll(0),
    onScrollBottom: () => {
      const el = mainScrollRef.current;
      if (el) setMainScroll(el.scrollHeight);
    },
    mainScrollRef,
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
          Loopback HTTP API (default <code>127.0.0.1:9876</code>). This dashboard is a first-class
          graphical client of the same daemon as the TUI.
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
      <HelpOverlay open={helpOpen} onClose={() => setHelpOpen(false)} />
      <Sidebar
        width={sidebarWidth}
        collapsed={sidebarCollapsed}
        onToggleCollapsed={toggleCollapsed}
        onBeginResize={beginResize}
        themes={themes}
        themeId={theme.id}
        onThemeId={setThemeId}
        sessionId={sessionId}
        navByCategory={navByCategory}
        activeOp={operation.id}
        activeTitle={operation.title}
        onSelectOp={setActiveOp}
        capabilityAvailable={capabilityAvailable}
      />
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
        <div className="main" ref={mainScrollRef}>
          <OperationView
            operation={operation}
            variant={variant}
            variantId={variantId}
            setVariantId={setVariantId}
            formValues={formValues}
            setFormValues={setFormValues}
            capabilityAvailable={capabilityAvailable}
            runTask={runTask}
            onCancel={onCancel}
            tabTask={tabTask}
            health={health}
            capabilities={capabilities}
            sessions={sessions}
            clientId={clientId}
            sessionId={sessionId}
            apiBase={getApiBase()}
            taskContextCount={Object.keys(taskByContext).length}
            onJump={setActiveOp}
            taskByContext={taskByContext}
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
  capabilityAvailable: (n: string) => boolean;
  runTask: () => Promise<void>;
  onCancel: () => Promise<void>;
  tabTask: TabTaskState;
  health: DaemonMessage | null;
  capabilities: DaemonMessage | null;
  sessions: unknown[];
  clientId: string | null;
  sessionId: string | null;
  apiBase: string;
  taskContextCount: number;
  onJump: (opId: string) => void;
  taskByContext: Record<string, TabTaskState>;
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
    clientId,
    sessionId,
    apiBase,
    taskContextCount,
    onJump,
    taskByContext,
    onNewSession,
  } = props;

  if (operation.id === "dashboard") {
    return (
      <DashboardPanelView
        health={health}
        capabilities={capabilities}
        sessions={sessions}
        clientId={clientId}
        sessionId={sessionId}
        onNewSession={onNewSession}
        taskContexts={taskContextCount}
        onJump={onJump}
      />
    );
  }

  if (operation.id === "history") {
    return (
      <HistoryPanelView clientId={clientId} sessionId={sessionId} taskByContext={taskByContext} />
    );
  }

  if (operation.id === "settings") {
    return (
      <SettingsPanelView
        clientId={clientId}
        sessionId={sessionId}
        apiBase={apiBase}
        capabilities={capabilities}
      />
    );
  }

  if (operation.id === "report") {
    return <ReportPanelView />;
  }

  if (operation.id === "cluster") {
    return <ClusterPanelView />;
  }

  if (operation.id === "proxy") {
    return <ProxyPanelView />;
  }

  if (operation.variants.length === 0) {
    return (
      <div className="card">
        <h2>{operation.title}</h2>
        <p className="muted">{operation.description}</p>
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