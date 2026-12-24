export interface ProgressSummary {
  headline: string;
  detail?: string;
  eventCount: number;
}

/** User-facing dispatch target labels (enforcement still uses `local-subnet`). */
export function formatProgressMessage(raw: string): string {
  return raw
    .replaceAll("(target: local-subnet)", "(target: local /24, route-inferred)")
    .replaceAll("target: local-subnet", "target: local /24, route-inferred")
    .replaceAll("(target: —)", "(target: local inventory)")
    .replaceAll("target: —", "local LAN");
}

function parseEventLine(line: string): Record<string, unknown> | null {
  try {
    const ev = JSON.parse(line) as Record<string, unknown>;
    return ev;
  } catch {
    return null;
  }
}

export function summarizeProgressLines(lines: string[]): ProgressSummary {
  if (lines.length === 0) {
    return { headline: "No events yet.", eventCount: 0 };
  }

  let latestType = "";
  let completed: number | undefined;
  let total: number | undefined;
  let message: string | undefined;

  for (const line of lines) {
    const ev = parseEventLine(line);
    if (!ev) continue;
    const t = String(ev.type ?? ev.kind ?? "");
    latestType = t;
    const prog = ev.progress as Record<string, unknown> | undefined;
    if (prog && typeof prog.completed === "number") completed = prog.completed;
    if (prog && typeof prog.total === "number") total = prog.total;
    if (typeof ev.message === "string") message = formatProgressMessage(ev.message);
  }

  if (latestType === "TaskCancelled") {
    return { headline: "Task cancelled.", detail: message, eventCount: lines.length };
  }
  if (latestType === "TaskCompleted") {
    return { headline: "Task completed.", detail: message, eventCount: lines.length };
  }
  if (latestType === "TaskFailed") {
    return { headline: "Task failed.", detail: message, eventCount: lines.length };
  }
  if (latestType === "TaskStarted") {
    return { headline: "Task started.", eventCount: lines.length };
  }
  if (completed !== undefined && total !== undefined && total > 0) {
    const pct = Math.round((completed / total) * 100);
    return {
      headline: `In progress: ${completed.toLocaleString()} / ${total.toLocaleString()} (${pct}%)`,
      eventCount: lines.length,
    };
  }
  if (latestType === "TaskProgress") {
    return {
      headline: "Task in progress…",
      detail: message,
      eventCount: lines.length,
    };
  }
  if (message) {
    return {
      headline: latestType === "TaskLog" ? "Runtime log" : `${lines.length} event(s)`,
      detail: message,
      eventCount: lines.length,
    };
  }

  return {
    headline: `${lines.length} runtime event${lines.length === 1 ? "" : "s"} received.`,
    eventCount: lines.length,
  };
}

export function summarizeSessionsPayload(sessions: unknown): {
  headline: string;
  rows: Array<{ label: string; value: string }>;
} {
  if (!Array.isArray(sessions)) {
    if (sessions && typeof sessions === "object") {
      const s = sessions as Record<string, unknown>;
      const list = Array.isArray(s.sessions) ? s.sessions : [];
      const active = s.active_count ?? list.length;
      const completed = s.completed_count ?? 0;
      return {
        headline: `${list.length} session(s) · ${String(active)} active · ${String(completed)} completed tasks`,
        rows: list.slice(0, 8).map((item, i) => {
          const row = item as Record<string, unknown>;
          const id = String(row.session_id ?? row.id ?? `session-${i + 1}`);
          const surface = String(row.surface ?? "—");
          return { label: id.slice(0, 8), value: surface };
        }),
      };
    }
    return { headline: "No session data.", rows: [] };
  }

  return {
    headline: `${sessions.length} open session(s)`,
    rows: sessions.slice(0, 8).map((item, i) => {
      const row = item as Record<string, unknown>;
      const id = String(row.session_id ?? row.id ?? `session-${i + 1}`);
      return { label: id.slice(0, 8), value: String(row.surface ?? "—") };
    }),
  };
}

export function summarizeCapabilities(capabilities: unknown): {
  headline: string;
  bullets: string[];
} {
  if (!capabilities || typeof capabilities !== "object") {
    return { headline: "Capabilities unavailable.", bullets: [] };
  }
  const c = capabilities as Record<string, unknown>;
  const runtime = c.runtime as Record<string, unknown> | undefined;
  const kinds = runtime?.task_kinds;
  const kindList = Array.isArray(kinds) ? kinds.map(String) : [];
  const bullets: string[] = [];
  if (typeof c.supports_cancellation === "boolean") {
    bullets.push(`Cancellation: ${c.supports_cancellation ? "supported" : "not supported"}`);
  }
  if (kindList.length > 0) {
    bullets.push(`${kindList.length} advertised task kinds`);
    bullets.push(kindList.slice(0, 12).join(", ") + (kindList.length > 12 ? "…" : ""));
  }
  return {
    headline: kindList.length ? `${kindList.length} operations available on this daemon` : "Daemon capability set loaded",
    bullets,
  };
}