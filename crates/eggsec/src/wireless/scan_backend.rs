//! Platform-specific Wi-Fi scan command execution (Linux `iwlist`, macOS `airport`).

use crate::error::{EggsecError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiScanBackend {
    LinuxIwlist,
    MacOsAirport,
}

pub fn wifi_scan_backend() -> Option<WifiScanBackend> {
    if cfg!(target_os = "linux") {
        Some(WifiScanBackend::LinuxIwlist)
    } else if cfg!(target_os = "macos") {
        Some(WifiScanBackend::MacOsAirport)
    } else {
        None
    }
}

const MACOS_AIRPORT: &str =
    "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport";

/// Run the platform Wi-Fi scan subprocess and return stdout (UTF-8 lossy at parse time).
pub async fn fetch_wifi_scan_output(interface: &str) -> Result<String> {
    use tokio::process::Command;

    let backend = wifi_scan_backend().ok_or_else(|| {
        EggsecError::Config("Wi-Fi passive scan is supported only on Linux and macOS".to_string())
    })?;

    let output = match backend {
        WifiScanBackend::LinuxIwlist => Command::new("iwlist")
            .args([interface, "scan"])
            .output()
            .await
            .map_err(map_iwlist_spawn_error)?,
        WifiScanBackend::MacOsAirport => {
            let mut cmd = Command::new(MACOS_AIRPORT);
            cmd.arg("-s");
            if !interface.is_empty() && interface != "auto" {
                cmd.args(["-I", interface]);
            }
            cmd.output()
                .await
                .map_err(|e| EggsecError::Network(format!("airport scan failed: {e}")))?
        }
    };

    if !output.status.success() {
        return Err(map_scan_stderr(
            backend,
            &output.stderr,
            output.status.code(),
        ));
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn map_iwlist_spawn_error(e: std::io::Error) -> EggsecError {
    let msg = if e.to_string().contains("not found") || e.to_string().contains("No such file") {
        "iwlist command not found (install wireless-tools package and ensure in PATH)".to_string()
    } else {
        format!("iwlist scan failed: {e}")
    };
    EggsecError::Network(msg)
}

fn map_scan_stderr(backend: WifiScanBackend, stderr: &[u8], code: Option<i32>) -> EggsecError {
    let stderr = String::from_utf8_lossy(stderr);
    let stderr_l = stderr.to_lowercase();
    let msg = if stderr_l.contains("operation not permitted")
        || stderr_l.contains("permission denied")
        || stderr_l.contains("not permitted")
    {
        match backend {
            WifiScanBackend::LinuxIwlist => "iwlist scan failed: Operation not permitted. run as root or grant CAP_NET_ADMIN (setcap cap_net_admin+ep /sbin/iwlist or use sudo)".to_string(),
            WifiScanBackend::MacOsAirport => "airport scan failed: permission denied. run with sufficient privileges or grant Location/Wi-Fi access to the terminal".to_string(),
        }
    } else if stderr.trim().is_empty() {
        format!(
            "{} scan failed with exit code {}",
            match backend {
                WifiScanBackend::LinuxIwlist => "iwlist",
                WifiScanBackend::MacOsAirport => "airport",
            },
            code.unwrap_or(-1)
        )
    } else {
        format!("Wi-Fi scan failed: {}", stderr.trim())
    };
    EggsecError::Network(msg)
}
