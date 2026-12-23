//! Wireless/BLE device selection → secondary scan dispatch and packet tab handoff.

use super::notifications::{Notification, NotificationSeverity};
use super::App;
use crate::tabs::wireless::WirelessFocusArea;
use crate::tabs::wireless_device::DeviceScanKind;
use crate::tabs::Tab;
use eggsec_runtime::RunRequest;

impl App {
    /// When Wireless results are focused and a row is selected, Enter runs an
    /// existing scan against that device (port scan / wireless rescan).
    #[cfg(feature = "wireless")]
    pub(crate) fn try_dispatch_wireless_selected_device_scan(&mut self) -> bool {
        if self.has_active_task() || self.current_tab != Tab::Wireless {
            return false;
        }
        if self.tabs.wireless.focus_area != WirelessFocusArea::Results {
            return false;
        }
        let Some(req) = self.tabs.wireless.device_target_run_request() else {
            return false;
        };
        self.dispatch_auxiliary_run_request(req)
    }

    #[cfg(not(feature = "wireless"))]
    pub(crate) fn try_dispatch_wireless_selected_device_scan(&mut self) -> bool {
        false
    }

    #[cfg(feature = "wireless")]
    pub(crate) fn open_packet_capture_from_wireless_selection(&mut self) {
        use crate::tabs::wireless_device::PacketHandoff;

        if self.has_active_task() {
            return;
        }

        let handoff: Option<PacketHandoff> = match self.current_tab {
            Tab::Wireless => self.tabs.wireless.packet_handoff(),
            Tab::Ble => {
                let iface = self.tabs.wireless.interface();
                self.tabs.ble.packet_handoff(iface)
            }
            _ => None,
        };

        let Some(handoff) = handoff else {
            self.overlay.notification = Some(Notification::new(
                "Select a device in results, then press p for packet capture".to_string(),
                NotificationSeverity::Warning,
            ));
            return;
        };

        #[cfg(not(feature = "packet-inspection"))]
        {
            let _ = handoff;
            self.overlay.notification = Some(Notification::new(
                "Packet inspection not compiled; rebuild with --features packet-inspection"
                    .to_string(),
                NotificationSeverity::Warning,
            ));
            return;
        }

        #[cfg(feature = "packet-inspection")]
        {
            self.tabs
                .packet
                .apply_capture_handoff(&handoff.interface, &handoff.filter);
            self.current_tab = Tab::Packet;
            self.mode = crate::app::input::InputMode::Normal;
            let detail = if handoff.filter.is_empty() {
                format!("Interface: {} — Enter to start capture", handoff.interface)
            } else {
                format!(
                    "Interface: {} · filter: {} — Enter to start capture",
                    handoff.interface, handoff.filter
                )
            };
            self.overlay.notification = Some(Notification::new(detail, NotificationSeverity::Info));
            self.needs_redraw = true;
        }
    }

    #[cfg(feature = "wireless")]
    pub(crate) fn dispatch_device_scan_from_selection(&mut self, kind: DeviceScanKind) -> bool {
        if self.has_active_task() {
            return false;
        }
        let req = match self.current_tab {
            Tab::Wireless => self.tabs.wireless.device_scan_run_request(kind),
            _ => None,
        };
        let Some(req) = req else {
            self.overlay.notification = Some(Notification::new(
                "Select a LAN host in Wireless results, then retry".to_string(),
                NotificationSeverity::Warning,
            ));
            return true;
        };
        self.dispatch_auxiliary_run_request(req)
    }

    fn dispatch_auxiliary_run_request(&mut self, req: RunRequest) -> bool {
        let desc = match eggsec::runtime_bridge::descriptor_for_run_request(&req) {
            Ok(d) => d,
            Err(e) => {
                self.set_error_for_current_tab(crate::app::tab_error::TabError::Target(
                    e.to_string(),
                ));
                return true;
            }
        };
        self.evaluate_policy_and_dispatch(desc, Some(req));
        true
    }
}
