# Eggsec Web UI

The web UI is a **loopback-only graphical client** of `eggsec-daemon`. It submits the same `TaskKind` / `RunRequest` payloads and `RuntimeSurface::TuiManual` sessions as the TUI daemon attach path. The **TUI remains the canonical human interface**.

## Prerequisites

- Daemon built with HTTP and (for real dispatch) the full executor:

```bash
cargo build -p eggsec-daemon --features "http-api,full-executor"
```

- Node.js 20+ for the SPA (`web-ui/`).

## Start the daemon (loopback)

For **local scans against `127.0.0.1`**, set the loopback fixture opt-in on the daemon process (same as Python/CLI lab docs):

```bash
export EGGSEC_ALLOW_LOOPBACK_FIXTURE=1
./target/debug/eggsec-daemon \
  --http-api \
  --http-bind 127.0.0.1:9876 \
  --full-executor \
  --socket-path /tmp/eggsec-daemon.sock
```

Optional: serve production build at `/ui/` on the same listener:

```bash
cd web-ui && npm ci && npm run build
./target/debug/eggsec-daemon --http-api --http-ui-dir ./web-ui/dist ...
```

Open `http://127.0.0.1:9876/ui/`.

## Development (Vite on loopback)

```bash
# terminal 1 — daemon as above
# terminal 2
cd web-ui
npm install
EGGSEC_DAEMON_HTTP=http://127.0.0.1:9876 npm run dev
```

Open `http://127.0.0.1:5173/ui/`. Vite proxies API routes to the daemon.

## Capability gating

`GET /capabilities` lists `runtime.task_kinds` the daemon will accept. Feature-gated families (packet, wireless/BLE, stress, NSE, …) show an **unavailable** panel when not advertised—mirror the TUI availability shells.

## Tab catalog

Regenerate JSON metadata from TUI `TabSpec`:

```bash
python3 scripts/export_web_ui_catalog.py
```

## Themes & keybindings

Packaged Halloy themes (`themes/*.toml`, same archive as the TUI) are exported for the web
shell and Tauri reuse:

```bash
python3 scripts/export_web_ui_themes.py
```

This writes `web-ui/src/theme/packaged-themes.json` plus shared `keybindings.ts` /
CSS variable tokens (`applyTheme.ts`). After editing `themes/*.toml`, run both
`python3 scripts/package_themes.py` (TUI) and `export_web_ui_themes.py` (web).

Shortcuts (mirrors TUI where practical):

- `Ctrl+P` — command palette (jump to tab, pick theme, new session, cancel)
- `Ctrl+T` — cycle packaged themes alphabetically
- `Ctrl+/` — keyboard shortcut reference
- `Ctrl+B` — collapse/expand the navigation panel (drag the separator to resize when expanded)
- `n` / `p` — next / previous surface (when focus is not in a form field)
- `Ctrl+U` / `Ctrl+D` — scroll the main pane by one page
- `Home` / `End` — scroll the main pane to top / bottom
- `Esc` — cancel the active task (when focus is not in a form field)
- Theme drop-down in the sidebar

Lab-only Cargo features (`stress-testing`, `db-pentest`, `web-proxy` intercept, `c2`, etc.) are omitted from the web navigation by policy; use the TUI/CLI on builds that enable them.

## Desktop shell (Tauri)

For a native window that starts or attaches to the loopback daemon and loads `/ui/`, see
**`docs/DESKTOP.md`**. The desktop shell imports the same theme tokens and keybindings from
`web-ui/src/theme/`.

## Security

- Default HTTP bind is **loopback only** (`validate_bind_addr` in `http.rs`).
- Public bind requires `--http-allow-public-bind` and logs a warning.
- Do not expose the daemon HTTP API on `0.0.0.0` without an explicit product decision and authentication.