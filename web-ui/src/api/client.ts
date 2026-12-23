/** Daemon HTTP client (loopback). Mirrors `crates/eggsec-daemon/src/http.rs` routes. */

const CLIENT_ID_KEY = "eggsec-web-ui-client-id";
const API_BASE_KEY = "eggsec-web-ui-api-base";

export function getApiBase(): string {
  return localStorage.getItem(API_BASE_KEY) ?? "";
}

export function setApiBase(base: string): void {
  localStorage.setItem(API_BASE_KEY, base.replace(/\/$/, ""));
}

export function getStoredClientId(): string | null {
  return localStorage.getItem(CLIENT_ID_KEY);
}

export function setStoredClientId(id: string): void {
  localStorage.setItem(CLIENT_ID_KEY, id);
}

function url(path: string): string {
  const base = getApiBase();
  return `${base}${path}`;
}

async function parseJson(resp: Response): Promise<unknown> {
  const text = await resp.text();
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(text || resp.statusText);
  }
}

export type DaemonMessage = Record<string, unknown>;

export async function getHealth(): Promise<DaemonMessage> {
  const resp = await fetch(url("/health"));
  if (!resp.ok) throw new Error(`health: ${resp.status}`);
  return (await parseJson(resp)) as DaemonMessage;
}

export async function getCapabilities(): Promise<DaemonMessage> {
  const resp = await fetch(url("/capabilities"));
  if (!resp.ok) throw new Error(`capabilities: ${resp.status}`);
  return (await parseJson(resp)) as DaemonMessage;
}

export async function declareClient(): Promise<string> {
  const resp = await fetch(url("/clients/declare"), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      kind: { type: "WebUi" },
      label: "eggsec-web-ui",
    }),
  });
  const body = (await parseJson(resp)) as DaemonMessage;
  if (!resp.ok) {
    throw new Error(String(body.message ?? resp.statusText));
  }
  if (body.type !== "ClientDeclared" || typeof body.client_id !== "string") {
    throw new Error("unexpected declare response");
  }
  setStoredClientId(body.client_id);
  return body.client_id;
}

function authHeaders(clientId: string): HeadersInit {
  return { "X-Eggsec-Client-Id": clientId };
}

export async function listSessions(clientId: string): Promise<DaemonMessage> {
  const resp = await fetch(url("/sessions"), {
    headers: authHeaders(clientId),
  });
  return (await parseJson(resp)) as DaemonMessage;
}

export async function createSession(
  clientId: string,
  surface: string = "TuiManual",
): Promise<DaemonMessage> {
  const resp = await fetch(url("/sessions"), {
    method: "POST",
    headers: {
      ...authHeaders(clientId),
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ surface, labels: ["web-ui"] }),
  });
  const body = (await parseJson(resp)) as DaemonMessage;
  if (body.type === "Error") {
    throw new Error(String(body.message ?? "create session failed"));
  }
  return body;
}

export async function getSnapshot(
  clientId: string,
  sessionId: string,
): Promise<DaemonMessage> {
  const resp = await fetch(url(`/sessions/${sessionId}/snapshot`), {
    headers: authHeaders(clientId),
  });
  return (await parseJson(resp)) as DaemonMessage;
}

export async function submitTask(
  clientId: string,
  sessionId: string,
  taskKind: unknown,
  surface: string = "TuiManual",
): Promise<DaemonMessage> {
  const resp = await fetch(url(`/sessions/${sessionId}/tasks`), {
    method: "POST",
    headers: {
      ...authHeaders(clientId),
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      request: {
        task_kind: taskKind,
        surface,
        labels: ["web-ui"],
      },
    }),
  });
  return (await parseJson(resp)) as DaemonMessage;
}

export async function cancelTask(
  clientId: string,
  sessionId: string,
  taskId: string,
): Promise<DaemonMessage> {
  const resp = await fetch(
    url(`/sessions/${sessionId}/tasks/${taskId}/cancel`),
    {
      method: "POST",
      headers: authHeaders(clientId),
    },
  );
  return (await parseJson(resp)) as DaemonMessage;
}

export async function cancelActive(
  clientId: string,
  sessionId: string,
): Promise<DaemonMessage> {
  const resp = await fetch(url(`/sessions/${sessionId}/cancel-active`), {
    method: "POST",
    headers: authHeaders(clientId),
  });
  return (await parseJson(resp)) as DaemonMessage;
}

export async function getTaskResult(
  clientId: string,
  sessionId: string,
  taskId: string,
): Promise<DaemonMessage> {
  const resp = await fetch(url(`/sessions/${sessionId}/tasks/${taskId}`), {
    headers: authHeaders(clientId),
  });
  return (await parseJson(resp)) as DaemonMessage;
}

/** Fetch-based SSE so we can send `X-Eggsec-Client-Id`. */
export function subscribeEvents(
  clientId: string,
  sessionId: string,
  onMessage: (data: DaemonMessage) => void,
  onError: (err: unknown) => void,
  signal?: AbortSignal,
): void {
  const base = getApiBase();
  void (async () => {
    try {
      const resp = await fetch(`${base}/sessions/${sessionId}/events`, {
        headers: {
          ...authHeaders(clientId),
          Accept: "text/event-stream",
        },
        signal,
      });
      if (!resp.ok || !resp.body) {
        throw new Error(`events: ${resp.status}`);
      }
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let idx: number;
        while ((idx = buffer.indexOf("\n\n")) >= 0) {
          const chunk = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 2);
          for (const line of chunk.split("\n")) {
            if (line.startsWith("data:")) {
              const payload = line.slice(5).trim();
              if (payload) {
                try {
                  onMessage(JSON.parse(payload) as DaemonMessage);
                } catch {
                  /* skip */
                }
              }
            }
          }
        }
      }
    } catch (e) {
      if (signal?.aborted) return;
      onError(e);
    }
  })();
}

export function advertisedTaskKinds(capabilities: DaemonMessage): Set<string> {
  const caps = capabilities.capabilities as Record<string, unknown> | undefined;
  const runtime = caps?.runtime as Record<string, unknown> | undefined;
  const kinds = runtime?.task_kinds as Array<{ name: string }> | undefined;
  return new Set((kinds ?? []).map((k) => k.name));
}