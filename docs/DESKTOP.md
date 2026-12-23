# Eggsec desktop (Tauri)

The desktop app is a **packager only**: it starts (or attaches to) **eggsec-daemon** on loopback and shows the same **web UI** as a native window. Assessment logic, enforcement, and task execution stay in the daemon/engine — not in the shell.

The **TUI remains the canonical human interface**.

## Prerequisites

1. **Daemon** with HTTP API and executor:

   ```bash
   cargo build -p eggsec-daemon --features "http-api,full-executor"
   ```

2. **Web UI** production build:

   ```bash
   cd web-ui && npm ci && npm run build
   ```

3. **Tauri system libraries** on Linux (WebKitGTK, GTK 3): see [Tauri prerequisites](https://tauri.app/start/prerequisites/).

## Quick start

From the repository root:

```bash
cd desktop
npm install
EGGSEC_REPO_ROOT="$(cd .. && pwd)" npm run tauri dev
```

On first launch the shell:

1. Uses an existing healthy daemon on `http://127.0.0.1:9876` if present.
2. Otherwise spawns `eggsec-daemon` with `--http-api`, `--full-executor`, and `--http-ui-dir` pointing at `web-ui/dist`.
3. Opens the webview at `http://127.0.0.1:9876/ui/`.

Loopback lab targets use the same opt-in as CLI/Python docs: the shell sets `EGGSEC_ALLOW_LOOPBACK_FIXTURE=1` on the child daemon process.

## Attach-only mode

If you already run the daemon (see `docs/WEB_UI.md`):

```bash
export EGGSEC_DESKTOP_MANAGE_DAEMON=0
export EGGSEC_DAEMON_HTTP=http://127.0.0.1:9876
cd desktop && npm run tauri dev
```

## Overrides

| Variable | Default | Meaning |
|----------|---------|---------|
| `EGGSEC_REPO_ROOT` | walk up from cwd | Locates `target/*/eggsec-daemon` and `web-ui/dist` |
| `EGGSEC_DAEMON` | under repo `target/` or `PATH` | Daemon binary when spawning |
| `EGGSEC_WEB_UI_DIR` | `$REPO/web-ui/dist` | Static files for `/ui/` |
| `EGGSEC_HTTP_BIND` | `127.0.0.1:9876` | `--http-bind` when spawning |
| `EGGSEC_DAEMON_HTTP` | derived from bind | Health-check / attach URL |
| `EGGSEC_DESKTOP_MANAGE_DAEMON` | spawn if needed | Set to `0` to never spawn |

## Production build

```bash
cd desktop
EGGSEC_REPO_ROOT="$(cd .. && pwd)" npm run tauri build
```

Installers are emitted under `desktop/src-tauri/target/release/bundle/`. Packaged builds still expect a co-located or PATH-resolvable `eggsec-daemon` and bundled `web-ui/dist` unless you wire custom paths at install time.

## Security

- Same loopback-only posture as `docs/WEB_UI.md`: default bind is `127.0.0.1`.
- The shell does not expose new APIs; it is a webview + optional daemon child process.
- Do not point the webview at a remote daemon URL without an explicit product decision and authentication.

## Related docs

- Web UI: `docs/WEB_UI.md`
- Daemon: `docs/DAEMON.md`