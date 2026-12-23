# Eggsec desktop (Tauri)

Thin desktop packager around the **loopback web UI** and **eggsec-daemon**. The TUI remains the canonical human interface; this crate does not implement scanners or dispatch.

## Prerequisites

- Linux: WebKitGTK and GTK 3 ([Tauri prerequisites](https://tauri.app/start/prerequisites/))
- Rust toolchain and Node.js 20+
- Built daemon and web UI:

```bash
cargo build -p eggsec-daemon --features "http-api,full-executor"
cd web-ui && npm ci && npm run build
```

## Run (development)

From the repository root:

```bash
cd desktop
npm install
EGGSEC_REPO_ROOT="$(cd .. && pwd)" npm run tauri dev
```

The shell spawns `eggsec-daemon` on `127.0.0.1:9876` (unless one is already healthy), serves `web-ui/dist` at `/ui/`, and opens a webview to that URL.

## Attach to an existing daemon

```bash
EGGSEC_DESKTOP_MANAGE_DAEMON=0 EGGSEC_DAEMON_HTTP=http://127.0.0.1:9876 npm run tauri dev
```

## Environment

| Variable | Purpose |
|----------|---------|
| `EGGSEC_REPO_ROOT` | Repo root for `target/debug/eggsec-daemon` and `web-ui/dist` |
| `EGGSEC_DAEMON` | Path to `eggsec-daemon` binary |
| `EGGSEC_WEB_UI_DIR` | Path to built `web-ui/dist` |
| `EGGSEC_HTTP_BIND` | Bind address when spawning (default `127.0.0.1:9876`) |
| `EGGSEC_DAEMON_HTTP` | Origin to probe/attach (default from bind) |
| `EGGSEC_DESKTOP_MANAGE_DAEMON` | `0` = never spawn; default spawn if not healthy |

See `docs/DESKTOP.md` for the full user guide.