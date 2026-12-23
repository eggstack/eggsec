//! Eggsec desktop shell — spawns or attaches to loopback `eggsec-daemon` and
//! shows the existing web UI in a webview. No engine logic lives here.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tauri::{Manager, RunEvent, WebviewUrl, WebviewWindowBuilder};

const DEFAULT_HTTP_BIND: &str = "127.0.0.1:9876";

struct ManagedDaemon {
    child: Mutex<Option<Child>>,
}

#[derive(Debug)]
struct DaemonLaunchError {
    message: String,
}

impl DaemonLaunchError {
    fn msg(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

fn http_origin_from_bind(bind: &str) -> String {
    if bind.starts_with("http://") || bind.starts_with("https://") {
        bind.trim_end_matches('/').to_string()
    } else {
        format!("http://{}", bind.trim_end_matches('/'))
    }
}

fn resolve_repo_root() -> Option<PathBuf> {
    if let Ok(root) = std::env::var("EGGSEC_REPO_ROOT") {
        let path = PathBuf::from(root);
        if path.join("crates/eggsec-daemon").is_dir() {
            return Some(path);
        }
    }

    let mut dir = std::env::current_dir().ok()?;
    loop {
        if dir.join("web-ui").is_dir() && dir.join("crates/eggsec-daemon").is_dir() {
            return Some(dir);
        }
        if !dir.pop() {
            break;
        }
    }
    None
}

fn resolve_daemon_binary(repo_root: Option<&Path>) -> Result<PathBuf, DaemonLaunchError> {
    if let Ok(path) = std::env::var("EGGSEC_DAEMON") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
        return Err(DaemonLaunchError::msg(format!(
            "EGGSEC_DAEMON is set but not a file: {}",
            path.display()
        )));
    }

    if let Some(root) = repo_root {
        for sub in ["target/debug/eggsec-daemon", "target/release/eggsec-daemon"] {
            let candidate = root.join(sub);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }

    if let Ok(path) = which_daemon_on_path() {
        return Ok(path);
    }

    Err(DaemonLaunchError::msg(
        "Could not find eggsec-daemon. Build with \
         `cargo build -p eggsec-daemon --features http-api,full-executor` \
         or set EGGSEC_DAEMON to the binary path.",
    ))
}

fn which_daemon_on_path() -> Result<PathBuf, std::io::Error> {
    let output = Command::new("which").arg("eggsec-daemon").output()?;
    if !output.status.success() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "eggsec-daemon not on PATH",
        ));
    }
    let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
    Ok(PathBuf::from(path))
}

fn resolve_web_ui_dir(repo_root: Option<&Path>) -> Result<PathBuf, DaemonLaunchError> {
    if let Ok(dir) = std::env::var("EGGSEC_WEB_UI_DIR") {
        let path = PathBuf::from(dir);
        if path.is_dir() {
            return Ok(path);
        }
        return Err(DaemonLaunchError::msg(format!(
            "EGGSEC_WEB_UI_DIR is not a directory: {}",
            path.display()
        )));
    }

    if let Some(root) = repo_root {
        let dist = root.join("web-ui/dist");
        if dist.is_dir() {
            return Ok(dist);
        }
        return Err(DaemonLaunchError::msg(format!(
            "Built web UI not found at {}. Run `cd web-ui && npm ci && npm run build`.",
            dist.display()
        )));
    }

    Err(DaemonLaunchError::msg(
        "Set EGGSEC_WEB_UI_DIR to the built web-ui/dist directory.",
    ))
}

fn health_check_ok(origin: &str, timeout: Duration) -> bool {
    let url = format!("{}/health", origin.trim_end_matches('/'));
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if probe_health_get(&url) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    false
}

fn probe_health_get(url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    let host = parsed.host_str().unwrap_or("127.0.0.1");
    let port = parsed.port().unwrap_or(80);
    let path = parsed.path();
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
    );

    let Ok(mut stream) = TcpStream::connect((host, port)) else {
        return false;
    };
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(2))).ok();
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }

    let mut buf = [0u8; 512];
    let Ok(n) = stream.read(&mut buf) else {
        return false;
    };
    let head = String::from_utf8_lossy(&buf[..n]);
    head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200")
}

fn should_manage_daemon() -> bool {
    match std::env::var("EGGSEC_DESKTOP_MANAGE_DAEMON").as_deref() {
        Ok("0") | Ok("false") | Ok("no") => false,
        Ok("1") | Ok("true") | Ok("yes") => true,
        _ => true,
    }
}

fn ensure_daemon() -> Result<(String, Option<Child>), DaemonLaunchError> {
    let bind = std::env::var("EGGSEC_HTTP_BIND").unwrap_or_else(|_| DEFAULT_HTTP_BIND.to_string());
    let origin = std::env::var("EGGSEC_DAEMON_HTTP")
        .map(|v| http_origin_from_bind(&v))
        .unwrap_or_else(|_| http_origin_from_bind(&bind));

    if health_check_ok(&origin, Duration::from_millis(800)) {
        return Ok((origin, None));
    }

    if !should_manage_daemon() {
        return Err(DaemonLaunchError::msg(format!(
            "No daemon at {origin}. Start eggsec-daemon with --http-api or set \
             EGGSEC_DESKTOP_MANAGE_DAEMON=1 to let the shell spawn one."
        )));
    }

    let repo_root = resolve_repo_root();
    let daemon_bin = resolve_daemon_binary(repo_root.as_deref())?;
    let ui_dir = resolve_web_ui_dir(repo_root.as_deref())?;

    let socket_path = std::env::temp_dir().join(format!(
        "eggsec-desktop-{}.sock",
        std::process::id()
    ));
    if socket_path.exists() {
        let _ = std::fs::remove_file(&socket_path);
    }

    let mut child = Command::new(&daemon_bin)
        .arg("--http-api")
        .arg("--http-bind")
        .arg(&bind)
        .arg("--full-executor")
        .arg("--socket-path")
        .arg(&socket_path)
        .arg("--http-ui-dir")
        .arg(&ui_dir)
        .arg("--log-level")
        .arg("info")
        .env("EGGSEC_ALLOW_LOOPBACK_FIXTURE", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            DaemonLaunchError::msg(format!(
                "Failed to spawn {}: {e}",
                daemon_bin.display()
            ))
        })?;

    let child_origin = http_origin_from_bind(&bind);
    if !health_check_ok(&child_origin, Duration::from_secs(45)) {
        let mut err_detail = String::new();
        if let Some(mut stderr) = child.stderr.take() {
            let mut buf = Vec::new();
            if stderr.read_to_end(&mut buf).is_ok() {
                err_detail = String::from_utf8_lossy(&buf).to_string();
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        return Err(DaemonLaunchError::msg(format!(
            "eggsec-daemon did not become healthy at {child_origin} within 45s. {err_detail}"
        )));
    }

    Ok((child_origin, Some(child)))
}

fn stop_managed_daemon(state: &ManagedDaemon) {
    let mut guard = state
        .child
        .lock()
        .expect("daemon child lock poisoned");
    if let Some(mut child) = guard.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let (origin, child) = ensure_daemon().map_err(|e| {
                tauri::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::NotConnected,
                    e.message,
                ))
            })?;

            app.manage(ManagedDaemon {
                child: Mutex::new(child),
            });

            let ui_url = format!("{origin}/ui/");
            let parsed = ui_url.parse().map_err(|e: url::ParseError| {
                tauri::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    e.to_string(),
                ))
            })?;

            WebviewWindowBuilder::new(app, "main", WebviewUrl::External(parsed))
                .title("Eggsec")
                .inner_size(1280.0, 900.0)
                .min_inner_size(800.0, 600.0)
                .build()?;

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building tauri application");

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            if let Some(state) = app_handle.try_state::<ManagedDaemon>() {
                stop_managed_daemon(state.inner());
            }
        }
    });
}