//! Opt-in gate for canned demo/fixture dispatch (TUI-test, CI, authorized labs).
//!
//! Magic names such as `fixture` / `fixture.lab` and BLE fixture env markers do
//! **not** return synthetic results unless [`demo_fixture_enabled`] is true.
//! Normal targets always follow live scanner/capture paths.

/// Master switch for synthetic port/packet/wireless/BLE demo results.
pub fn demo_fixture_enabled() -> bool {
    std::env::var("EGGSEC_ALLOW_DEMO_FIXTURE")
        .map(|v| v == "1")
        .unwrap_or(false)
}

/// Canned port-scan map (`target fixture` / `fixture.lab`).
pub fn port_scan_demo_active(target: &str) -> bool {
    demo_fixture_enabled() && crate::scanner::ports::is_fixture_target(target)
}

/// Canned capture list/decode (`interface fixture` or packet capture fixture env).
#[cfg(feature = "packet-inspection")]
pub fn packet_capture_demo_active(interface: &str) -> bool {
    if !demo_fixture_enabled() {
        return false;
    }
    interface.eq_ignore_ascii_case("fixture")
        || std::env::var("EGGSEC_PACKET_CAPTURE_FIXTURE")
            .map(|v| v == "1")
            .unwrap_or(false)
}

#[cfg(not(feature = "packet-inspection"))]
pub fn packet_capture_demo_active(_interface: &str) -> bool {
    false
}

/// Canned Wi‑Fi scan (`interface fixture`).
#[cfg(feature = "wireless")]
pub fn wireless_demo_active(interface: &str) -> bool {
    demo_fixture_enabled() && interface.eq_ignore_ascii_case("fixture")
}

/// Canned BLE discovery (`EGGSEC_BLE_FIXTURE=1` plus master demo switch).
#[cfg(feature = "wireless")]
pub fn ble_demo_active() -> bool {
    demo_fixture_enabled()
        && std::env::var("EGGSEC_BLE_FIXTURE")
            .map(|v| v == "1")
            .unwrap_or(false)
}

/// Canned LAN hygiene checks (`EGGSEC_LAN_FIXTURE=1` plus master demo switch).
#[cfg(feature = "wireless")]
pub fn lan_hygiene_fixture_active() -> bool {
    demo_fixture_enabled()
        && std::env::var("EGGSEC_LAN_FIXTURE")
            .map(|v| v == "1")
            .unwrap_or(false)
}

/// Canned LAN enrichment (`EGGSEC_LAN_FIXTURE=1` plus master demo switch).
#[cfg(feature = "wireless")]
pub fn lan_enrichment_fixture_active() -> bool {
    lan_hygiene_fixture_active()
}

/// Canned LAN exposed-services sweep (`EGGSEC_LAN_FIXTURE=1`).
#[cfg(feature = "wireless")]
pub fn lan_exposed_fixture_active() -> bool {
    lan_hygiene_fixture_active()
}

/// Canned full LAN scan (`EGGSEC_LAN_FIXTURE=1` plus master demo switch).
#[cfg(feature = "wireless")]
pub fn lan_scan_fixture_active() -> bool {
    lan_hygiene_fixture_active()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_env(key: &str, value: Option<&str>, f: impl FnOnce()) {
        let prior = std::env::var(key).ok();
        match value {
            Some(v) => std::env::set_var(key, v),
            None => std::env::remove_var(key),
        }
        f();
        match prior {
            Some(v) => std::env::set_var(key, v),
            None => std::env::remove_var(key),
        }
    }

    #[test]
    fn demo_fixture_gate_contract() {
        with_env("EGGSEC_ALLOW_DEMO_FIXTURE", None, || {
            with_env("EGGSEC_BLE_FIXTURE", None, || {
                with_env("EGGSEC_PACKET_CAPTURE_FIXTURE", None, || {
                    assert!(!port_scan_demo_active("fixture"));
                    assert!(!port_scan_demo_active("fixture.lab"));
                    #[cfg(feature = "packet-inspection")]
                    assert!(!packet_capture_demo_active("fixture"));
                    #[cfg(feature = "wireless")]
                    assert!(!ble_demo_active());
                });
            });
        });

        with_env("EGGSEC_ALLOW_DEMO_FIXTURE", Some("1"), || {
            assert!(port_scan_demo_active("fixture"));
            assert!(port_scan_demo_active("FIXTURE.LAB"));
            assert!(!port_scan_demo_active("192.0.2.1"));
            #[cfg(feature = "packet-inspection")]
            {
                assert!(packet_capture_demo_active("fixture"));
                assert!(!packet_capture_demo_active("eth0"));
            }
            with_env("EGGSEC_BLE_FIXTURE", None, || {
                #[cfg(feature = "wireless")]
                assert!(!ble_demo_active());
            });
            with_env("EGGSEC_BLE_FIXTURE", Some("1"), || {
                #[cfg(feature = "wireless")]
                assert!(ble_demo_active());
            });
        });

        with_env("EGGSEC_ALLOW_DEMO_FIXTURE", None, || {
            with_env("EGGSEC_BLE_FIXTURE", Some("1"), || {
                #[cfg(feature = "wireless")]
                assert!(!ble_demo_active());
            });
        });
    }
}
