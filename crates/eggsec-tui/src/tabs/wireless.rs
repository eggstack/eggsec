use crate::app::tab_error::TabError;
use crate::components::visual::{
    aggregate_wifi_channels, device_kind_counts, device_kind_mix_lines, port_sweep_grid_lines,
    severity_mix_lines, wifi_channel_spectrum_lines,
};
use crate::components::{
    empty_state_paragraph, InputField, InputGroup, ProgressGauge, ScrollableText,
};
use crate::tabs::wireless_device::{
    packet_filter_for_lan_ip, packet_filter_for_wifi_bssid, packet_handoff_for_interface,
    port_scan_device_request, wireless_scan_request, PacketHandoff,
};
use crate::tabs::{AppState, TabInput, TabRender, TabState};
use crate::tc;
#[cfg(feature = "wireless-advanced")]
use eggsec::wireless::active::ActiveWirelessAttackResult;
use eggsec::wireless::{
    DhcpRogueCheckResult, DnsTrustCheckResult, LanDiscoverResult, LanExposedServicesResult,
    LanScanResult, WirelessInventoryResult, WirelessScanResult, EXPOSED_SERVICE_PORTS,
};
use eggsec_runtime::request::LanDiscoverDepth;
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::Style,
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
    Frame,
};
use rustc_hash::FxHashMap;
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WirelessSurface {
    WifiScan,
    LanDiscover,
    LanScan,
    LocalLab,
    AdapterInventory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalLabCheck {
    DhcpRogue,
    DnsTrust,
    ExposedServices,
}

impl LocalLabCheck {
    pub fn cycle(self) -> Self {
        match self {
            Self::DhcpRogue => Self::DnsTrust,
            Self::DnsTrust => Self::ExposedServices,
            Self::ExposedServices => Self::DhcpRogue,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::DhcpRogue => "dhcp-rogue-check",
            Self::DnsTrust => "dns-trust-check",
            Self::ExposedServices => "lan-exposed-services",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum WirelessFocusArea {
    Inputs,
    #[cfg(feature = "wireless-advanced")]
    ActiveConfig,
    Results,
}

pub struct WirelessTab {
    pub surface: WirelessSurface,
    pub local_lab_check: LocalLabCheck,
    pub lan_depth: LanDiscoverDepth,
    pub inputs: InputGroup,
    pub results: Option<WirelessScanResult>,
    pub lan_results: Option<LanDiscoverResult>,
    pub lan_scan_results: Option<LanScanResult>,
    pub dhcp_results: Option<DhcpRogueCheckResult>,
    pub dns_results: Option<DnsTrustCheckResult>,
    pub exposed_results: Option<LanExposedServicesResult>,
    pub inventory_results: Option<WirelessInventoryResult>,
    pub progress: ProgressGauge,
    pub selected_device: Option<usize>,
    pub device_count: usize,
    pub state: AppState,
    pub results_view: ScrollableText,
    pub focus_area: WirelessFocusArea,
    pub error: Option<TabError>,
    #[cfg(feature = "wireless-advanced")]
    pub active_mode: bool,
    #[cfg(feature = "wireless-advanced")]
    pub active_inputs: InputGroup,
    #[cfg(feature = "wireless-advanced")]
    pub dry_run: bool,
    #[cfg(feature = "wireless-advanced")]
    pub active_results: Option<ActiveWirelessAttackResult>,
}

impl WirelessTab {
    pub fn new() -> Self {
        let inputs = InputGroup::new().add(InputField::new("Wireless Interface"));

        Self {
            surface: WirelessSurface::WifiScan,
            local_lab_check: LocalLabCheck::DhcpRogue,
            lan_depth: LanDiscoverDepth::Quick,
            inputs,
            results: None,
            lan_results: None,
            lan_scan_results: None,
            dhcp_results: None,
            dns_results: None,
            exposed_results: None,
            inventory_results: None,
            progress: ProgressGauge::new("Scanning..."),
            selected_device: None,
            device_count: 0,
            state: AppState::Idle,
            results_view: ScrollableText::new("Results"),
            focus_area: WirelessFocusArea::Inputs,
            error: None,
            #[cfg(feature = "wireless-advanced")]
            active_mode: false,
            #[cfg(feature = "wireless-advanced")]
            active_inputs: {
                let mut group = InputGroup::new();
                group = group
                    .add(InputField::new("BSSID (optional)").with_value(""))
                    .add(InputField::new("Client MAC (optional)").with_value(""))
                    .add(InputField::new("Frame Count").with_value("100"))
                    .add(InputField::new("Rate Limit (fps)").with_value("10"));
                group
            },
            #[cfg(feature = "wireless-advanced")]
            dry_run: true,
            #[cfg(feature = "wireless-advanced")]
            active_results: None,
        }
    }

    pub fn get_results(&self) -> Option<&WirelessScanResult> {
        self.results.as_ref()
    }

    pub fn surface_label(&self) -> &'static str {
        match self.surface {
            WirelessSurface::WifiScan => "Wi-Fi scan",
            WirelessSurface::LanDiscover => "LAN devices",
            WirelessSurface::LanScan => "LAN scan",
            WirelessSurface::LocalLab => "Local lab",
            WirelessSurface::AdapterInventory => "Adapter inventory",
        }
    }

    fn surface_title_suffix(&self) -> String {
        match self.surface {
            WirelessSurface::WifiScan => {
                format!(
                    " {} [m] next mode · interface required ",
                    self.surface_label()
                )
            }
            WirelessSurface::LanDiscover => format!(
                " {} [m] next mode · [e] depth {:?} · interface optional ",
                self.surface_label(),
                self.lan_depth
            ),
            WirelessSurface::LanScan => format!(
                " {} [m] next mode · active discovery + ports · interface optional ",
                self.surface_label()
            ),
            WirelessSurface::LocalLab => format!(
                " {} [m] next mode · [n] {} · interface optional ",
                self.surface_label(),
                self.local_lab_check.label()
            ),
            WirelessSurface::AdapterInventory => {
                format!(
                    " {} [m] next mode · no interface needed ",
                    self.surface_label()
                )
            }
        }
    }

    /// Catalog operation id for the active surface (Wireless tab multiplexer).
    pub fn canonical_operation_id(&self) -> &'static str {
        #[cfg(feature = "wireless-advanced")]
        if self.active_mode {
            return "wireless-deauth";
        }
        match self.surface {
            WirelessSurface::WifiScan => "wireless",
            WirelessSurface::LanDiscover => "lan-discover",
            WirelessSurface::LanScan => "lan-scan",
            WirelessSurface::LocalLab => self.local_lab_check.label(),
            WirelessSurface::AdapterInventory => "wireless-inventory",
        }
    }

    fn can_start(&self) -> bool {
        #[cfg(feature = "wireless-advanced")]
        if self.active_mode {
            return self.active_attack_config().is_some();
        }
        match self.surface {
            WirelessSurface::WifiScan => !self.interface().is_empty(),
            WirelessSurface::LanDiscover
            | WirelessSurface::LanScan
            | WirelessSurface::LocalLab
            | WirelessSurface::AdapterInventory => true,
        }
    }

    pub fn cycle_surface(&mut self) {
        self.surface = match self.surface {
            WirelessSurface::WifiScan => WirelessSurface::LanDiscover,
            WirelessSurface::LanDiscover => WirelessSurface::LanScan,
            WirelessSurface::LanScan => WirelessSurface::LocalLab,
            WirelessSurface::LocalLab => WirelessSurface::AdapterInventory,
            WirelessSurface::AdapterInventory => WirelessSurface::WifiScan,
        };
    }

    pub fn cycle_local_lab_check(&mut self) {
        self.local_lab_check = self.local_lab_check.cycle();
    }

    pub fn toggle_lan_depth(&mut self) {
        self.lan_depth = match self.lan_depth {
            LanDiscoverDepth::Quick => LanDiscoverDepth::Enriched,
            LanDiscoverDepth::Enriched => LanDiscoverDepth::Quick,
        };
    }

    pub fn set_lan_results(&mut self, result: LanDiscoverResult) {
        self.lan_results = Some(result);
        self.state = AppState::Completed;
        self.device_count = self
            .lan_results
            .as_ref()
            .map(|r| r.devices.len())
            .unwrap_or(0);
        if self.selected_device.is_none() && self.device_count > 0 {
            self.selected_device = Some(0);
        }
        self.results_view.clear();
        self.results_view
            .add_line(Line::from(format!("LAN: {} device(s)", self.device_count)));
        self.results_view.add_line(Line::from(
            "j/k select · Enter quick port scan · f fingerprint · S full ports · R recon · p capture",
        ));
        if let Some(ref stored) = self.lan_results {
            for (i, d) in stored.devices.iter().enumerate() {
                let mac = d.mac_address.as_deref().unwrap_or("-");
                let label = d.friendly_name.as_deref().unwrap_or(d.device_kind.as_str());
                let selected = self.selected_device == Some(i);
                let prefix = if selected { "> " } else { "  " };
                self.results_view.add_line(Line::from(format!(
                    "{prefix}{} {} ({label})",
                    d.ip_address, mac
                )));
            }
        }
    }

    pub fn set_lan_scan_results(&mut self, result: LanScanResult) {
        self.lan_scan_results = Some(result.clone());
        self.state = AppState::Completed;
        self.device_count = result.hosts.len();
        if self.selected_device.is_none() && self.device_count > 0 {
            self.selected_device = Some(0);
        }
        self.results_view.clear();
        self.results_view.add_line(Line::from(format!(
            "LAN scan on {} — {} live / {} probed",
            result.subnet, result.hosts_alive, result.hosts_probed
        )));
        self.results_view.add_line(Line::from(
            "j/k select host · Enter port scan · f fingerprint · S full ports · R recon · p capture",
        ));
        for (i, h) in result.hosts.iter().enumerate() {
            let mac = h.mac_address.as_deref().unwrap_or("-");
            let selected = self.selected_device == Some(i);
            let prefix = if selected { "> " } else { "  " };
            let ports: Vec<_> = h.open_ports.iter().map(|p| p.port.to_string()).collect();
            self.results_view.add_line(Line::from(format!(
                "{prefix}{} {} [{}] ports=[{}]",
                h.ip_address,
                mac,
                h.discovery,
                ports.join(",")
            )));
        }
    }

    pub fn set_dhcp_results(&mut self, result: DhcpRogueCheckResult) {
        self.dhcp_results = Some(result);
        self.state = AppState::Completed;
        self.device_count = 0;
        self.selected_device = None;
        self.results_view.clear();
        self.results_view
            .add_line(Line::from("Rogue DHCP check complete"));
        if let Some(ref r) = self.dhcp_results {
            let mut sev = FxHashMap::default();
            for f in &r.findings {
                *sev.entry(f.severity.as_str().to_string()).or_default() += 1;
            }
            if !sev.is_empty() {
                for line in severity_mix_lines("Finding severity", &sev, 72) {
                    self.results_view.add_line(line);
                }
                self.results_view.add_line(Line::from(""));
            }
            if !r.offers.is_empty() {
                self.results_view.add_line(Line::from(Span::styled(
                    "DHCP offers:",
                    Style::default().fg(tc!(accent)),
                )));
                for o in &r.offers {
                    self.results_view.add_line(Line::from(format!(
                        "  server={} offered={} gateway={}",
                        o.server_ip,
                        o.offered_ip,
                        o.gateway.as_deref().unwrap_or("—")
                    )));
                }
                self.results_view.add_line(Line::from(""));
            }
            for f in &r.findings {
                self.results_view.add_line(Line::from(format!(
                    "[{}] {} — {}",
                    f.severity.as_str(),
                    f.title,
                    f.description
                )));
            }
        }
    }

    pub fn set_dns_results(&mut self, result: DnsTrustCheckResult) {
        self.dns_results = Some(result);
        self.state = AppState::Completed;
        self.device_count = 0;
        self.selected_device = None;
        self.results_view.clear();
        self.results_view
            .add_line(Line::from("DNS trust check complete"));
        if let Some(ref r) = self.dns_results {
            let mut sev = FxHashMap::default();
            for f in &r.findings {
                *sev.entry(f.severity.as_str().to_string()).or_default() += 1;
            }
            if !sev.is_empty() {
                for line in severity_mix_lines("Finding severity", &sev, 72) {
                    self.results_view.add_line(line);
                }
                self.results_view.add_line(Line::from(""));
            }
            self.results_view.add_line(Line::from(format!(
                "System: {}",
                r.system_resolver_answer.as_deref().unwrap_or("—")
            )));
            self.results_view.add_line(Line::from(format!(
                "Reference: {}",
                r.reference_resolver_answer.as_deref().unwrap_or("—")
            )));
            self.results_view.add_line(Line::from(""));
            for f in &r.findings {
                self.results_view.add_line(Line::from(format!(
                    "[{}] {} — {}",
                    f.severity.as_str(),
                    f.title,
                    f.description
                )));
            }
        }
    }

    pub fn set_exposed_results(&mut self, result: LanExposedServicesResult) {
        self.exposed_results = Some(result.clone());
        self.state = AppState::Completed;
        let hosts: Vec<String> = result
            .findings
            .iter()
            .map(|f| f.host.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        self.device_count = hosts.len();
        if self.selected_device.is_none() && self.device_count > 0 {
            self.selected_device = Some(0);
        }
        self.results_view.clear();
        self.results_view.add_line(Line::from(format!(
            "Exposed services on {} — {} finding(s)",
            result.subnet,
            result.findings.len()
        )));
        self.results_view.add_line(Line::from(
            "j/k select host · Enter quick port scan · p capture (with interface)",
        ));
        let open_ports: HashSet<u16> = result.findings.iter().map(|f| f.port).collect();
        let probed: Vec<u16> = EXPOSED_SERVICE_PORTS.to_vec();
        for line in port_sweep_grid_lines(&probed, &open_ports, "Exposed service ports (all hosts)")
        {
            self.results_view.add_line(line);
        }
        let mut sev = FxHashMap::default();
        for f in &result.findings {
            *sev.entry(f.severity.as_str().to_string()).or_default() += 1;
        }
        if !sev.is_empty() {
            self.results_view.add_line(Line::from(""));
            for line in severity_mix_lines("Severity", &sev, 72) {
                self.results_view.add_line(line);
            }
        }
        self.results_view.add_line(Line::from(""));
        for (i, host) in hosts.iter().enumerate() {
            let selected = self.selected_device == Some(i);
            let prefix = if selected { "> " } else { "  " };
            let ports: Vec<_> = result
                .findings
                .iter()
                .filter(|f| &f.host == host)
                .map(|f| f.port.to_string())
                .collect();
            self.results_view.add_line(Line::from(format!(
                "{prefix}{host} ports=[{}]",
                ports.join(",")
            )));
        }
    }

    pub fn set_inventory_results(&mut self, result: WirelessInventoryResult) {
        self.inventory_results = Some(result);
        self.state = AppState::Completed;
        self.device_count = self
            .inventory_results
            .as_ref()
            .map(|r| r.adapters.len())
            .unwrap_or(0);
        if self.selected_device.is_none() && self.device_count > 0 {
            self.selected_device = Some(0);
        }
        self.results_view.clear();
        self.results_view
            .add_line(Line::from(format!("Adapters: {}", self.device_count)));
        self.results_view.add_line(Line::from(
            "j/k select · Enter Wi‑Fi scan on adapter · p packet capture",
        ));
        if let Some(ref stored) = self.inventory_results {
            for (i, a) in stored.adapters.iter().enumerate() {
                let selected = self.selected_device == Some(i);
                let prefix = if selected { "> " } else { "  " };
                self.results_view.add_line(Line::from(format!(
                    "{prefix}{} ({})",
                    a.name,
                    a.mac_address.as_deref().unwrap_or("-")
                )));
            }
        }
    }

    pub fn device_count(&self) -> usize {
        self.device_count
    }

    pub fn select_next_device(&mut self) {
        if self.device_count == 0 {
            return;
        }
        let next = self
            .selected_device
            .map(|i| (i + 1) % self.device_count)
            .unwrap_or(0);
        self.selected_device = Some(next);
        self.refresh_device_list_display();
    }

    pub fn select_prev_device(&mut self) {
        if self.device_count == 0 {
            return;
        }
        let prev = self
            .selected_device
            .map(|i| if i == 0 { self.device_count - 1 } else { i - 1 })
            .unwrap_or(0);
        self.selected_device = Some(prev);
        self.refresh_device_list_display();
    }

    fn refresh_device_list_display(&mut self) {
        match self.surface {
            WirelessSurface::WifiScan => {
                if let Some(r) = self.results.clone() {
                    self.update_results_view(&r);
                }
            }
            WirelessSurface::LanDiscover => {
                if let Some(ref r) = self.lan_results {
                    self.set_lan_results(r.clone());
                }
            }
            WirelessSurface::LanScan => {
                if let Some(ref r) = self.lan_scan_results {
                    self.set_lan_scan_results(r.clone());
                }
            }
            WirelessSurface::AdapterInventory => {
                if let Some(ref r) = self.inventory_results {
                    self.set_inventory_results(r.clone());
                }
            }
            WirelessSurface::LocalLab => match self.local_lab_check {
                LocalLabCheck::DhcpRogue => {
                    if let Some(ref r) = self.dhcp_results {
                        self.set_dhcp_results(r.clone());
                    }
                }
                LocalLabCheck::DnsTrust => {
                    if let Some(ref r) = self.dns_results {
                        self.set_dns_results(r.clone());
                    }
                }
                LocalLabCheck::ExposedServices => {
                    if let Some(ref r) = self.exposed_results {
                        self.set_exposed_results(r.clone());
                    }
                }
            },
        }
    }

    fn exposed_hosts(&self) -> Vec<String> {
        let Some(r) = self.exposed_results.as_ref() else {
            return Vec::new();
        };
        r.findings
            .iter()
            .map(|f| f.host.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// IP target for LAN-directed scans from the selected row.
    pub fn selected_lan_ip(&self) -> Option<String> {
        let idx = self.selected_device?;
        match self.surface {
            WirelessSurface::LanDiscover => Some(
                self.lan_results
                    .as_ref()?
                    .devices
                    .get(idx)?
                    .ip_address
                    .clone(),
            ),
            WirelessSurface::LanScan => Some(
                self.lan_scan_results
                    .as_ref()?
                    .hosts
                    .get(idx)?
                    .ip_address
                    .clone(),
            ),
            WirelessSurface::LocalLab if self.local_lab_check == LocalLabCheck::ExposedServices => {
                self.exposed_hosts().get(idx).cloned()
            }
            _ => None,
        }
    }

    pub fn device_scan_run_request(
        &self,
        kind: super::wireless_device::DeviceScanKind,
    ) -> Option<eggsec_runtime::RunRequest> {
        if self.focus_area != WirelessFocusArea::Results {
            return None;
        }
        if let Some(ip) = self.selected_lan_ip() {
            return Some(super::wireless_device::device_scan_request(kind, &ip));
        }
        None
    }

    /// When Results are focused and a row is selected, dispatch a device-targeted scan.
    pub fn device_target_run_request(&self) -> Option<eggsec_runtime::RunRequest> {
        if self.focus_area != WirelessFocusArea::Results || self.selected_device.is_none() {
            return None;
        }
        let idx = self.selected_device?;
        match self.surface {
            WirelessSurface::WifiScan => {
                let net = self.results.as_ref()?.networks.get(idx)?;
                let iface = self.interface();
                if iface.is_empty() {
                    return None;
                }
                // Refresh Wi‑Fi scan (existing passive wireless operation).
                let _ = net;
                Some(wireless_scan_request(iface))
            }
            WirelessSurface::LanDiscover => {
                let dev = self.lan_results.as_ref()?.devices.get(idx)?;
                Some(port_scan_device_request(&dev.ip_address))
            }
            WirelessSurface::LanScan => {
                let host = self.lan_scan_results.as_ref()?.hosts.get(idx)?;
                Some(port_scan_device_request(&host.ip_address))
            }
            WirelessSurface::LocalLab => {
                let ip = self.selected_lan_ip()?;
                Some(port_scan_device_request(&ip))
            }
            WirelessSurface::AdapterInventory => {
                let adapter = self.inventory_results.as_ref()?.adapters.get(idx)?;
                Some(wireless_scan_request(&adapter.name))
            }
        }
    }

    pub fn packet_handoff(&self) -> Option<PacketHandoff> {
        if self.focus_area != WirelessFocusArea::Results {
            return None;
        }
        let idx = self.selected_device?;
        let iface = self.interface();
        match self.surface {
            WirelessSurface::WifiScan => {
                let net = self.results.as_ref()?.networks.get(idx)?;
                Some(packet_handoff_for_interface(
                    iface,
                    &packet_filter_for_wifi_bssid(&net.bssid),
                ))
            }
            WirelessSurface::LanDiscover => {
                let dev = self.lan_results.as_ref()?.devices.get(idx)?;
                Some(packet_handoff_for_interface(
                    iface,
                    &packet_filter_for_lan_ip(&dev.ip_address),
                ))
            }
            WirelessSurface::LanScan => {
                let host = self.lan_scan_results.as_ref()?.hosts.get(idx)?;
                Some(packet_handoff_for_interface(
                    iface,
                    &packet_filter_for_lan_ip(&host.ip_address),
                ))
            }
            WirelessSurface::AdapterInventory => {
                let adapter = self.inventory_results.as_ref()?.adapters.get(idx)?;
                Some(packet_handoff_for_interface(&adapter.name, ""))
            }
            WirelessSurface::LocalLab => {
                let ip = self.selected_lan_ip()?;
                Some(packet_handoff_for_interface(
                    iface,
                    &packet_filter_for_lan_ip(&ip),
                ))
            }
        }
    }

    #[cfg(feature = "wireless-advanced")]
    pub fn toggle_active_mode(&mut self) {
        self.active_mode = !self.active_mode;
        if !self.active_mode {
            for field in &mut self.active_inputs.fields {
                field.clear();
            }
            self.active_inputs.blur();
        }
    }

    #[cfg(feature = "wireless-advanced")]
    pub fn toggle_dry_run(&mut self) {
        self.dry_run = !self.dry_run;
    }

    #[cfg(feature = "wireless-advanced")]
    pub fn active_attack_config(
        &self,
    ) -> Option<(
        String,
        String,
        Option<String>,
        Option<String>,
        u64,
        u64,
        bool,
    )> {
        if !self.active_mode {
            return None;
        }
        let interface = self.inputs.fields.first()?.value.clone();
        if interface.is_empty() {
            return None;
        }
        let bssid = self.active_inputs.fields.get(0)?.value.trim().to_string();
        let client = self.active_inputs.fields.get(1)?.value.trim().to_string();
        let frame_count: u64 = self
            .active_inputs
            .fields
            .get(2)?
            .value
            .trim()
            .parse()
            .unwrap_or(100);
        let rate_limit: u64 = self
            .active_inputs
            .fields
            .get(3)?
            .value
            .trim()
            .parse()
            .unwrap_or(10);
        let attack_type = "deauth".to_string();
        Some((
            interface,
            attack_type,
            if bssid.is_empty() { None } else { Some(bssid) },
            if client.is_empty() {
                None
            } else {
                Some(client)
            },
            frame_count,
            rate_limit,
            self.dry_run,
        ))
    }

    #[cfg(feature = "wireless-advanced")]
    pub fn set_active_results(&mut self, results: ActiveWirelessAttackResult) {
        self.update_active_results_view(&results);
        self.active_results = Some(results);
        self.state = AppState::Completed;
    }

    #[cfg(feature = "wireless-advanced")]
    fn update_active_results_view(&mut self, result: &ActiveWirelessAttackResult) {
        use ratatui::style::Modifier;

        self.results_view.clear();

        self.results_view.add_line(Line::from(vec![Span::styled(
            format!("Active Attack: {}", result.attack_type),
            Style::default()
                .fg(tc!(danger))
                .add_modifier(Modifier::BOLD),
        )]));
        self.results_view.add_line(Line::from(""));
        self.results_view.add_line(Line::from(vec![
            Span::styled("Interface: ", Style::default().fg(tc!(text_dim))),
            Span::raw(result.interface.clone()),
        ]));
        if let Some(ref bssid) = result.target_bssid {
            self.results_view.add_line(Line::from(vec![
                Span::styled("Target BSSID: ", Style::default().fg(tc!(text_dim))),
                Span::raw(bssid.clone()),
            ]));
        }
        if let Some(ref client) = result.target_client {
            self.results_view.add_line(Line::from(vec![
                Span::styled("Target Client: ", Style::default().fg(tc!(text_dim))),
                Span::raw(client.clone()),
            ]));
        }
        self.results_view.add_line(Line::from(vec![
            Span::styled("Frames Sent: ", Style::default().fg(tc!(text_dim))),
            Span::raw(result.frames_sent.to_string()),
        ]));
        self.results_view.add_line(Line::from(vec![
            Span::styled("Duration: ", Style::default().fg(tc!(text_dim))),
            Span::raw(format!("{}s", result.duration_secs)),
        ]));
        self.results_view.add_line(Line::from(vec![
            Span::styled("Dry Run: ", Style::default().fg(tc!(text_dim))),
            Span::raw(result.dry_run.to_string()),
        ]));
        self.results_view.add_line(Line::from(""));

        if !result.findings.is_empty() {
            self.results_view.add_line(Line::from(vec![Span::styled(
                "Findings:",
                Style::default()
                    .fg(tc!(warning))
                    .add_modifier(Modifier::BOLD),
            )]));
            for finding in &result.findings {
                self.results_view.add_line(Line::from(vec![
                    Span::styled(
                        format!("  [{}] ", finding.severity),
                        Style::default().fg(tc!(warning)),
                    ),
                    Span::raw(finding.description.clone()),
                ]));
                if !finding.evidence.is_empty() {
                    self.results_view.add_line(Line::from(vec![
                        Span::styled("    Evidence: ", Style::default().fg(tc!(muted))),
                        Span::raw(finding.evidence.clone()),
                    ]));
                }
                if !finding.remediation.is_empty() {
                    self.results_view.add_line(Line::from(vec![
                        Span::styled("    Remediation: ", Style::default().fg(tc!(muted))),
                        Span::raw(finding.remediation.clone()),
                    ]));
                }
            }
            self.results_view.add_line(Line::from(""));
        }

        if !result.recommendations.is_empty() {
            self.results_view.add_line(Line::from(vec![Span::styled(
                "Recommendations:",
                Style::default().fg(tc!(info)).add_modifier(Modifier::BOLD),
            )]));
            for rec in &result.recommendations {
                self.results_view.add_line(Line::from(vec![
                    Span::styled("  • ", Style::default().fg(tc!(info))),
                    Span::raw(rec.clone()),
                ]));
            }
        }
    }

    pub fn interface(&self) -> &str {
        self.inputs
            .fields
            .first()
            .map(|f| f.value.as_str())
            .unwrap_or("")
    }

    pub fn set_results(&mut self, results: WirelessScanResult) {
        self.device_count = results.networks.len();
        if self.selected_device.is_none() && self.device_count > 0 {
            self.selected_device = Some(0);
        }
        self.update_results_view(&results);
        self.results = Some(results);
        self.state = AppState::Completed;
    }

    fn update_results_view(&mut self, results: &WirelessScanResult) {
        self.results_view.clear();

        let interface = results.interface.clone();
        let network_count = results.networks.len();
        self.device_count = network_count;

        self.results_view.add_line(Line::from(vec![
            Span::styled("Interface: ", Style::default().fg(tc!(warning))),
            Span::raw(interface),
        ]));

        self.results_view.add_line(Line::from(vec![
            Span::styled("Networks found: ", Style::default().fg(tc!(info))),
            Span::raw(network_count.to_string()),
        ]));

        if !results.networks.is_empty() {
            let mut signals: Vec<i32> =
                results.networks.iter().map(|n| n.signal_strength).collect();
            signals.sort_unstable();
            let min = signals.first().copied().unwrap_or(0);
            let max = signals.last().copied().unwrap_or(0);
            let avg = signals.iter().sum::<i32>() / signals.len() as i32;
            let mut channels: Vec<u8> = results.networks.iter().map(|n| n.channel).collect();
            channels.sort_unstable();
            channels.dedup();
            let ch_txt = channels
                .iter()
                .map(|c| c.to_string())
                .collect::<Vec<_>>()
                .join(",");
            self.results_view.add_line(Line::from(vec![
                Span::styled("Signal summary: ", Style::default().fg(tc!(info))),
                Span::raw(format!(
                    "min {min} · max {max} · avg {avg} dBm · channels [{ch_txt}]"
                )),
            ]));
        }

        self.results_view.add_line(Line::from(""));
        self.results_view.add_line(Line::from(
            "j/k select network · Enter refresh scan · p packet capture",
        ));
        self.results_view.add_line(Line::from(vec![
            Span::styled(format!("{:<20}", "SSID"), Style::default().fg(tc!(warning))),
            Span::styled(
                format!("{:<20}", "BSSID"),
                Style::default().fg(tc!(warning)),
            ),
            Span::styled(format!("{:<8}", "CH"), Style::default().fg(tc!(warning))),
            Span::styled(
                format!("{:<12}", "SECURITY"),
                Style::default().fg(tc!(warning)),
            ),
            Span::styled("SIGNAL", Style::default().fg(tc!(warning))),
        ]));

        for (i, network) in results.networks.iter().enumerate() {
            let selected = self.selected_device == Some(i);
            let row_prefix = if selected { "> " } else { "  " };
            let ssid_display = if network.ssid.len() > 18 {
                let truncate_pos = network
                    .ssid
                    .char_indices()
                    .take_while(|(i, _)| *i < 15)
                    .last()
                    .map(|(i, c)| i + c.len_utf8())
                    .unwrap_or(15);
                format!("{}...", &network.ssid[..truncate_pos])
            } else {
                network.ssid.clone()
            };
            self.results_view.add_line(Line::from(vec![
                Span::raw(row_prefix.to_string()),
                Span::styled(
                    format!("{:<20}", ssid_display),
                    Style::default().fg(tc!(success)),
                ),
                Span::raw(format!("{:<20}", network.bssid)),
                Span::raw(format!("{:<8}", network.channel)),
                Span::styled(
                    format!("{:<12}", network.security_type.as_str()),
                    Style::default().fg(match network.security_type {
                        eggsec::wireless::SecurityType::Open => tc!(error),
                        eggsec::wireless::SecurityType::WEP => tc!(error),
                        eggsec::wireless::SecurityType::WPA => tc!(warning),
                        _ => tc!(success),
                    }),
                ),
                Span::raw(format!("{} dBm", network.signal_strength)),
            ]));
        }

        if !results.recommendations.is_empty() {
            self.results_view.add_line(Line::from(""));
            self.results_view.add_line(Line::from(vec![Span::styled(
                "Recommendations:",
                Style::default().fg(tc!(warning)),
            )]));
            for rec in &results.recommendations {
                self.results_view.add_line(Line::from(vec![
                    Span::styled("  - ", Style::default().fg(tc!(info))),
                    Span::raw(rec.clone()),
                ]));
            }
        }

        // Active attacks notice
        #[cfg(feature = "wireless-advanced")]
        {
            self.results_view.add_line(Line::from(""));
            self.results_view.add_line(Line::from(vec![Span::styled(
                "Tip: An active deauth attack is also available from this tab.",
                Style::default().fg(tc!(info)),
            )]));
            self.results_view.add_line(Line::from(vec![Span::styled(
                "  Press 'a' to enter Active mode, fill in BSSID / Client / Frame Count / Rate Limit,",
                Style::default().fg(tc!(muted)),
            )]));
            self.results_view.add_line(Line::from(vec![Span::styled(
                "  then press Enter to launch (dry-run is on by default; press 'd' to toggle).",
                Style::default().fg(tc!(muted)),
            )]));
        }
    }

    pub fn start(&mut self) {
        if !self.can_start() {
            return;
        }
        self.state = AppState::Running;
        self.progress.current = 0;
        self.results_view.clear();
        self.error = None;
        match self.surface {
            WirelessSurface::WifiScan => {
                self.results = None;
            }
            WirelessSurface::LanDiscover => {
                self.lan_results = None;
            }
            WirelessSurface::LanScan => {
                self.lan_scan_results = None;
            }
            WirelessSurface::LocalLab => match self.local_lab_check {
                LocalLabCheck::DhcpRogue => self.dhcp_results = None,
                LocalLabCheck::DnsTrust => self.dns_results = None,
                LocalLabCheck::ExposedServices => self.exposed_results = None,
            },
            WirelessSurface::AdapterInventory => {
                self.inventory_results = None;
            }
        }
    }

    #[cfg(feature = "wireless-advanced")]
    pub fn start_active_attack(&mut self) {
        if self.active_attack_config().is_some() {
            self.state = AppState::Running;
            self.progress.current = 0;
            self.active_results = None;
            self.results_view.clear();
            self.error = None;
            // NOTE: UI state only. For direct_launch tabs, App::handle_enter()
            // detects the running state, calls build_current_task() (which uses
            // the TaskBuilder trait impl to produce WirelessActive), evaluates
            // policy via EnforcementContext, and spawns the TaskRunner if allowed.
            // Results are delivered centrally via state_update.rs -> set_active_results().
        }
    }

    pub fn stop(&mut self) {
        self.state = AppState::Idle;
    }

    pub fn update_progress(&mut self, completed: u64, total: u64) {
        self.progress.current = completed;
        self.progress.total = total;
    }

    pub fn scroll_results_up(&mut self) {
        self.results_view.scroll_up(1);
    }

    pub fn scroll_results_down(&mut self) {
        self.results_view.scroll_down(1);
    }
}

impl Default for WirelessTab {
    fn default() -> Self {
        Self::new()
    }
}

impl TabState for WirelessTab {
    #[cfg(test)]
    fn set_state(&mut self, state: AppState) {
        self.state = state;
    }

    fn state(&self) -> AppState {
        self.state.clone()
    }

    fn progress(&self) -> f64 {
        self.progress.percent() as f64
    }

    fn reset(&mut self) {
        self.state = AppState::Idle;
        self.results = None;
        self.lan_results = None;
        self.lan_scan_results = None;
        self.dhcp_results = None;
        self.dns_results = None;
        self.exposed_results = None;
        self.inventory_results = None;
        self.local_lab_check = LocalLabCheck::DhcpRogue;
        self.lan_depth = LanDiscoverDepth::Quick;
        self.progress.current = 0;
        self.selected_device = None;
        self.device_count = 0;
        self.progress.total = 0;
        self.results_view.clear();
        self.error = None;
        for field in &mut self.inputs.fields {
            field.clear();
        }
        #[cfg(feature = "wireless-advanced")]
        {
            self.active_mode = false;
            for field in &mut self.active_inputs.fields {
                field.clear();
            }
            self.active_inputs.blur();
            self.dry_run = true;
            self.active_results = None;
        }
        self.focus_area = WirelessFocusArea::Inputs;
    }

    fn set_error(&mut self, error: TabError) {
        self.state = AppState::Error(error.message());
        self.error = Some(error);
        self.progress.current = 0;
    }
}

impl TabRender for WirelessTab {
    fn render(&self, f: &mut Frame, area: Rect, insert_mode: bool) {
        #[cfg(feature = "wireless-advanced")]
        let active_height: u16 = if self.active_mode { 8 } else { 0 };

        #[cfg(not(feature = "wireless-advanced"))]
        let input_height: u16 = 5;
        #[cfg(feature = "wireless-advanced")]
        let input_height: u16 = 5 + active_height;

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(input_height), Constraint::Min(0)])
            .split(area);

        let input_area = chunks.first().copied().unwrap_or(area);
        let results_area = chunks.get(1).copied().unwrap_or_default();

        let surface_title = self.surface_title_suffix();
        let input_block = Block::default()
            .borders(Borders::ALL)
            .title({
                #[cfg(feature = "wireless-advanced")]
                {
                    if self.active_mode {
                        format!(" Wireless + Active Attack ·{surface_title} ")
                    } else {
                        format!(" Wireless ·{surface_title} ")
                    }
                }
                #[cfg(not(feature = "wireless-advanced"))]
                {
                    format!(" Wireless ·{surface_title} ")
                }
            })
            .border_style(
                Style::default().fg(if self.focus_area == WirelessFocusArea::Inputs {
                    tc!(border_focused)
                } else {
                    tc!(border)
                }),
            );
        let input_inner = input_block.inner(input_area);
        f.render_widget(input_block, input_area);

        let input_chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(3)])
            .split(input_inner);

        if let (Some(chunk), Some(field)) = (input_chunks.first(), self.inputs.fields.first()) {
            field.render(f, *chunk, insert_mode);
        }

        #[cfg(feature = "wireless-advanced")]
        if self.active_mode {
            let active_block = Block::default()
                .borders(Borders::ALL)
                .title(format!(
                    " Active Attack Configuration (dry_run: {}) [a] toggle ",
                    self.dry_run
                ))
                .border_style(Style::default().fg(
                    if self.focus_area == WirelessFocusArea::ActiveConfig {
                        tc!(border_focused)
                    } else {
                        tc!(border)
                    },
                ));
            let active_area = Rect {
                x: input_inner.x,
                y: input_inner.y + 3,
                width: input_inner.width,
                height: 7,
            };
            let active_inner = active_block.inner(active_area);
            f.render_widget(active_block, active_area);

            let active_chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(1),
                    Constraint::Length(1),
                    Constraint::Length(1),
                    Constraint::Length(1),
                ])
                .split(active_inner);

            for (i, chunk) in active_chunks.iter().enumerate() {
                if let Some(field) = self.active_inputs.fields.get(i) {
                    field.render(f, *chunk, insert_mode);
                }
            }
        }

        if self.state == AppState::Running {
            self.progress.render(f, results_area);
        } else if let Some(ref err) = self.error {
            let error_block = Block::default()
                .borders(Borders::ALL)
                .title(" Results ")
                .border_style(Style::default().fg(
                    if self.focus_area == WirelessFocusArea::Results {
                        tc!(border_focused)
                    } else {
                        tc!(border)
                    },
                ));
            let error_inner = error_block.inner(results_area);
            f.render_widget(error_block, results_area);
            let error_text = Paragraph::new(format!("Error: {}", err.message()))
                .style(Style::default().fg(tc!(error)));
            f.render_widget(error_text, error_inner);
        } else if !self.results_view.is_empty() {
            let show_spectrum = matches!(self.surface, WirelessSurface::WifiScan)
                && self
                    .results
                    .as_ref()
                    .is_some_and(|r| !r.networks.is_empty());
            let show_lan_port_map = matches!(self.surface, WirelessSurface::LanScan)
                && self
                    .lan_scan_results
                    .as_ref()
                    .is_some_and(|r| !r.hosts.is_empty());
            let show_lan_kind_mix = matches!(self.surface, WirelessSurface::LanDiscover)
                && self
                    .lan_results
                    .as_ref()
                    .is_some_and(|r| !r.devices.is_empty());
            if show_spectrum {
                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Length(9), Constraint::Min(0)])
                    .split(results_area);
                let spectrum_area = chunks.first().copied().unwrap_or(results_area);
                let list_area = chunks.get(1).copied().unwrap_or(results_area);
                if let Some(ref scan) = self.results {
                    let pairs: Vec<(u8, i32)> = scan
                        .networks
                        .iter()
                        .map(|n| (n.channel, n.signal_strength))
                        .collect();
                    let points = aggregate_wifi_channels(&pairs);
                    let lines = wifi_channel_spectrum_lines(&points, spectrum_area.width);
                    let spectrum = Paragraph::new(lines).block(
                        Block::default()
                            .borders(Borders::BOTTOM)
                            .border_style(Style::default().fg(tc!(border))),
                    );
                    f.render_widget(spectrum, spectrum_area);
                }
                self.results_view.render(f, list_area, Some(tc!(success)));
            } else if show_lan_kind_mix {
                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Length(10), Constraint::Min(0)])
                    .split(results_area);
                let chart_area = chunks.first().copied().unwrap_or(results_area);
                let list_area = chunks.get(1).copied().unwrap_or(results_area);
                if let Some(ref lan) = self.lan_results {
                    let counts = device_kind_counts(&lan.devices);
                    let lines =
                        device_kind_mix_lines("LAN device kinds", &counts, chart_area.width);
                    let chart = Paragraph::new(lines).block(
                        Block::default()
                            .borders(Borders::BOTTOM)
                            .border_style(Style::default().fg(tc!(border))),
                    );
                    f.render_widget(chart, chart_area);
                }
                self.results_view.render(f, list_area, Some(tc!(success)));
            } else if show_lan_port_map {
                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Length(11), Constraint::Min(0)])
                    .split(results_area);
                let chart_area = chunks.first().copied().unwrap_or(results_area);
                let list_area = chunks.get(1).copied().unwrap_or(results_area);
                if let Some(ref scan) = self.lan_scan_results {
                    let open_ports: std::collections::HashSet<u16> =
                        if let Some(idx) = self.selected_device {
                            scan.hosts
                                .get(idx)
                                .map(|h| h.open_ports.iter().map(|p| p.port).collect())
                                .unwrap_or_default()
                        } else {
                            scan.hosts
                                .iter()
                                .flat_map(|h| h.open_ports.iter().map(|p| p.port))
                                .collect()
                        };
                    let subtitle = if let Some(idx) = self.selected_device {
                        scan.hosts
                            .get(idx)
                            .map(|h| format!("Host {} (selected)", h.ip_address))
                            .unwrap_or_else(|| "All live hosts (any open)".to_string())
                    } else {
                        "All live hosts (any open)".to_string()
                    };
                    let lines =
                        port_sweep_grid_lines(EXPOSED_SERVICE_PORTS, &open_ports, &subtitle);
                    let chart = Paragraph::new(lines).block(
                        Block::default()
                            .borders(Borders::BOTTOM)
                            .border_style(Style::default().fg(tc!(border))),
                    );
                    f.render_widget(chart, chart_area);
                }
                self.results_view.render(f, list_area, Some(tc!(success)));
            } else {
                self.results_view
                    .render(f, results_area, Some(tc!(success)));
            }
        } else {
            let placeholder =
                empty_state_paragraph("Results", "Results will appear here after scanning");
            f.render_widget(placeholder, results_area);
        }
    }
}

impl TabInput for WirelessTab {
    fn ensure_input_focus(&mut self) {
        if self.focus_area == WirelessFocusArea::Inputs {
            crate::tabs::core::ensure_group_field_focused(&mut self.inputs);
        }
    }

    fn stop(&mut self) {
        WirelessTab::stop(self);
    }

    fn handle_focus_next(&mut self) {
        if self.is_running() {
            return;
        }
        match self.focus_area {
            WirelessFocusArea::Inputs => {
                self.inputs.blur();
                #[cfg(feature = "wireless-advanced")]
                if self.active_mode {
                    self.focus_area = WirelessFocusArea::ActiveConfig;
                    if !self.active_inputs.fields.is_empty() {
                        self.active_inputs.focus(0);
                    }
                    return;
                }
                self.focus_area = WirelessFocusArea::Results;
            }
            #[cfg(feature = "wireless-advanced")]
            WirelessFocusArea::ActiveConfig => {
                self.active_inputs.blur();
                self.focus_area = WirelessFocusArea::Results;
            }
            WirelessFocusArea::Results => {
                self.focus_area = WirelessFocusArea::Inputs;
                if !self.inputs.fields.is_empty() {
                    self.inputs.focus(0);
                }
            }
        }
    }

    fn handle_focus_prev(&mut self) {
        if self.is_running() {
            return;
        }
        match self.focus_area {
            WirelessFocusArea::Inputs => {
                self.inputs.blur();
                self.focus_area = WirelessFocusArea::Results;
            }
            #[cfg(feature = "wireless-advanced")]
            WirelessFocusArea::ActiveConfig => {
                self.active_inputs.blur();
                self.focus_area = WirelessFocusArea::Inputs;
                if !self.inputs.fields.is_empty() {
                    self.inputs.focus(0);
                }
            }
            WirelessFocusArea::Results => {
                #[cfg(feature = "wireless-advanced")]
                if self.active_mode {
                    self.focus_area = WirelessFocusArea::ActiveConfig;
                    if !self.active_inputs.fields.is_empty() {
                        self.active_inputs.focus(0);
                    }
                    return;
                }
                self.focus_area = WirelessFocusArea::Inputs;
                if !self.inputs.fields.is_empty() {
                    self.inputs.focus(0);
                }
            }
        }
    }

    fn handle_char(&mut self, c: char) {
        if self.is_running() {
            return;
        }
        if c == 'm' {
            self.inputs.blur();
            self.cycle_surface();
            return;
        }
        if !self.inputs.is_focused() {
            if self.surface == WirelessSurface::LocalLab && c == 'n' {
                self.cycle_local_lab_check();
                return;
            }
            if self.surface == WirelessSurface::LanDiscover && c == 'e' {
                self.toggle_lan_depth();
                return;
            }
        }
        match self.focus_area {
            WirelessFocusArea::Inputs => {
                #[cfg(feature = "wireless-advanced")]
                if c == 'a' && !self.inputs.is_focused() {
                    self.toggle_active_mode();
                    return;
                }
                self.inputs.insert(c);
            }
            #[cfg(feature = "wireless-advanced")]
            WirelessFocusArea::ActiveConfig => {
                if c == 'd' && !self.active_inputs.is_focused() {
                    self.toggle_dry_run();
                    return;
                }
                self.active_inputs.insert(c);
            }
            WirelessFocusArea::Results => {}
        }
    }

    fn handle_backspace(&mut self) {
        if self.is_running() {
            return;
        }
        match self.focus_area {
            WirelessFocusArea::Inputs => self.inputs.backspace(),
            #[cfg(feature = "wireless-advanced")]
            WirelessFocusArea::ActiveConfig => self.active_inputs.backspace(),
            WirelessFocusArea::Results => {}
        }
    }

    fn handle_paste(&mut self, text: &str) {
        if self.is_running() {
            return;
        }
        match self.focus_area {
            WirelessFocusArea::Inputs => self.inputs.paste(text),
            #[cfg(feature = "wireless-advanced")]
            WirelessFocusArea::ActiveConfig => self.active_inputs.paste(text),
            WirelessFocusArea::Results => {}
        }
    }

    fn handle_enter(&mut self) {
        if self.is_running() {
            return;
        }
        if self.focus_area == WirelessFocusArea::Results {
            return;
        }
        if self.focus_area == WirelessFocusArea::Inputs && self.inputs.is_focused() {
            self.inputs.blur();
            return;
        }
        #[cfg(feature = "wireless-advanced")]
        if self.focus_area == WirelessFocusArea::ActiveConfig
            && self.active_inputs.is_focused()
            && self.active_mode
        {
            if self.active_attack_config().is_some() {
                self.start_active_attack();
            } else {
                self.active_inputs.blur();
            }
            return;
        }
        #[cfg(feature = "wireless-advanced")]
        if self.focus_area == WirelessFocusArea::ActiveConfig && self.active_inputs.is_focused() {
            self.active_inputs.blur();
            return;
        }
        self.start();
    }

    fn handle_escape(&mut self) {
        if self.is_running() {
            self.stop();
            return;
        }
        self.focus_area = WirelessFocusArea::Inputs;
        self.inputs.blur();
        #[cfg(feature = "wireless-advanced")]
        self.active_inputs.blur();
    }

    fn handle_up(&mut self) {
        if self.is_running() {
            return;
        }
        if self.focus_area == WirelessFocusArea::Results {
            if self.device_count > 0 {
                self.select_prev_device();
            } else {
                self.scroll_results_up();
            }
        }
    }

    fn handle_down(&mut self) {
        if self.is_running() {
            return;
        }
        if self.focus_area == WirelessFocusArea::Results {
            if self.device_count > 0 {
                self.select_next_device();
            } else {
                self.scroll_results_down();
            }
        }
    }

    fn handle_left(&mut self) -> bool {
        if self.is_running() {
            return false;
        }
        match self.focus_area {
            WirelessFocusArea::Inputs if self.inputs.is_focused() => self.inputs.move_left(),
            #[cfg(feature = "wireless-advanced")]
            WirelessFocusArea::ActiveConfig if self.active_inputs.is_focused() => {
                self.active_inputs.move_left()
            }
            _ => false,
        }
    }

    fn handle_right(&mut self) -> bool {
        if self.is_running() {
            return false;
        }
        match self.focus_area {
            WirelessFocusArea::Inputs if self.inputs.is_focused() => self.inputs.move_right(),
            #[cfg(feature = "wireless-advanced")]
            WirelessFocusArea::ActiveConfig if self.active_inputs.is_focused() => {
                self.active_inputs.move_right()
            }
            _ => false,
        }
    }

    fn handle_word_forward(&mut self) {
        if self.is_running() {
            return;
        }
        match self.focus_area {
            WirelessFocusArea::Inputs => self.inputs.move_word_forward(),
            #[cfg(feature = "wireless-advanced")]
            WirelessFocusArea::ActiveConfig => self.active_inputs.move_word_forward(),
            _ => {}
        }
    }

    fn handle_word_backward(&mut self) {
        if self.is_running() {
            return;
        }
        match self.focus_area {
            WirelessFocusArea::Inputs => self.inputs.move_word_backward(),
            #[cfg(feature = "wireless-advanced")]
            WirelessFocusArea::ActiveConfig => self.active_inputs.move_word_backward(),
            _ => {}
        }
    }

    fn handle_home(&mut self) {
        if self.is_running() {
            return;
        }
        match self.focus_area {
            WirelessFocusArea::Inputs => self.inputs.move_home(),
            #[cfg(feature = "wireless-advanced")]
            WirelessFocusArea::ActiveConfig => self.active_inputs.move_home(),
            WirelessFocusArea::Results => self.results_view.scroll_to_top(),
        }
    }

    fn handle_end(&mut self) {
        if self.is_running() {
            return;
        }
        match self.focus_area {
            WirelessFocusArea::Inputs => self.inputs.move_end(),
            #[cfg(feature = "wireless-advanced")]
            WirelessFocusArea::ActiveConfig => self.active_inputs.move_end(),
            WirelessFocusArea::Results => self.results_view.scroll_to_bottom(),
        }
    }

    fn handle_top(&mut self) {
        if self.is_running() {
            return;
        }
        match self.focus_area {
            WirelessFocusArea::Inputs => {
                if !self.inputs.fields.is_empty() {
                    self.inputs.focus(0);
                }
            }
            #[cfg(feature = "wireless-advanced")]
            WirelessFocusArea::ActiveConfig => {
                if !self.active_inputs.fields.is_empty() {
                    self.active_inputs.focus(0);
                }
            }
            WirelessFocusArea::Results => {
                self.results_view.scroll_to_top();
            }
        }
    }

    fn handle_bottom(&mut self) {
        if self.is_running() {
            return;
        }
        match self.focus_area {
            WirelessFocusArea::Inputs => {
                self.inputs.blur();
                #[cfg(feature = "wireless-advanced")]
                if self.active_mode {
                    self.focus_area = WirelessFocusArea::ActiveConfig;
                    return;
                }
                self.focus_area = WirelessFocusArea::Results;
            }
            #[cfg(feature = "wireless-advanced")]
            WirelessFocusArea::ActiveConfig => {
                self.active_inputs.blur();
                self.focus_area = WirelessFocusArea::Results;
            }
            WirelessFocusArea::Results => {
                self.results_view.scroll_to_bottom();
            }
        }
    }

    fn handle_copy(&mut self) -> Option<String> {
        if self.is_running() {
            return None;
        }
        if self.focus_area == WirelessFocusArea::Results {
            Some(self.results_view.get_content())
        } else {
            None
        }
    }

    fn is_input_focused(&self) -> bool {
        match self.focus_area {
            WirelessFocusArea::Inputs => self.inputs.is_focused(),
            #[cfg(feature = "wireless-advanced")]
            WirelessFocusArea::ActiveConfig => self.active_inputs.is_focused(),
            WirelessFocusArea::Results => false,
        }
    }

    fn page_up(&mut self, page_size: usize) {
        if self.is_running() {
            return;
        }
        if self.focus_area == WirelessFocusArea::Results {
            for _ in 0..page_size {
                self.results_view.scroll_up(1);
            }
        }
    }

    fn page_down(&mut self, page_size: usize) {
        if self.is_running() {
            return;
        }
        if self.focus_area == WirelessFocusArea::Results {
            for _ in 0..page_size {
                self.results_view.scroll_down(1);
            }
        }
    }

    fn primary_target(&self) -> Option<String> {
        Some(self.interface().to_string())
    }
}

#[cfg(all(test, feature = "wireless"))]
mod surface_tests {
    use super::*;

    #[test]
    fn start_wifi_surface_requires_interface() {
        let mut tab = WirelessTab::new();
        tab.surface = WirelessSurface::WifiScan;
        tab.start();
        assert_eq!(tab.state, AppState::Idle);
        tab.inputs.fields[0].value = "wlan0".to_string();
        tab.start();
        assert_eq!(tab.state, AppState::Running);
    }

    #[test]
    fn canonical_operation_id_tracks_surface() {
        let mut tab = WirelessTab::new();
        assert_eq!(tab.canonical_operation_id(), "wireless");
        tab.surface = WirelessSurface::AdapterInventory;
        assert_eq!(tab.canonical_operation_id(), "wireless-inventory");
    }
}

#[cfg(all(test, feature = "wireless-advanced"))]
mod tests {
    use super::*;
    use crate::app::task_management::TaskBuilder;

    #[test]
    fn test_active_attack_config_none_when_inactive() {
        let tab = WirelessTab::new();
        assert!(tab.active_attack_config().is_none());
    }

    #[test]
    fn test_active_attack_config_none_without_interface() {
        let mut tab = WirelessTab::new();
        tab.active_mode = true;
        tab.active_inputs.fields[0].value = "AA:BB:CC:DD:EE:FF".to_string();
        assert!(tab.active_attack_config().is_none());
    }

    #[test]
    fn test_active_attack_config_returns_values() {
        let mut tab = WirelessTab::new();
        tab.active_mode = true;
        tab.inputs.fields[0].value = "wlan0".to_string();
        tab.active_inputs.fields[0].value = "AA:BB:CC:DD:EE:FF".to_string();
        tab.active_inputs.fields[1].value = "11:22:33:44:55:66".to_string();
        tab.active_inputs.fields[2].value = "250".to_string();
        tab.active_inputs.fields[3].value = "20".to_string();
        tab.dry_run = false;

        let cfg = tab
            .active_attack_config()
            .expect("config should be present");
        assert_eq!(cfg.0, "wlan0");
        assert_eq!(cfg.1, "deauth");
        assert_eq!(cfg.2.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
        assert_eq!(cfg.3.as_deref(), Some("11:22:33:44:55:66"));
        assert_eq!(cfg.4, 250);
        assert_eq!(cfg.5, 20);
        assert!(!cfg.6);
    }

    #[test]
    fn test_active_attack_config_omits_empty_optional_macs() {
        let mut tab = WirelessTab::new();
        tab.active_mode = true;
        tab.inputs.fields[0].value = "wlan0".to_string();
        tab.active_inputs.fields[0].value = "".to_string();
        tab.active_inputs.fields[1].value = "".to_string();

        let cfg = tab
            .active_attack_config()
            .expect("config should be present");
        assert!(cfg.2.is_none());
        assert!(cfg.3.is_none());
    }

    #[test]
    fn test_build_run_request_returns_wireless_active_variant() {
        use crate::app::task_management::TaskBuilder;
        let mut tab = WirelessTab::new();
        tab.active_mode = true;
        tab.inputs.fields[0].value = "wlan0".to_string();
        tab.active_inputs.fields[0].value = "AA:BB:CC:DD:EE:FF".to_string();
        tab.dry_run = true;

        let req = tab
            .build_run_request()
            .expect("run request should be present");
        match req.task_kind {
            eggsec_runtime::request::TaskKind::WirelessActive(params) => {
                assert_eq!(params.interface.as_deref(), Some("wlan0"));
                assert_eq!(params.target_bssid.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
            }
            _ => panic!("expected WirelessActive task kind"),
        }
    }

    #[test]
    fn test_set_active_results_renders_and_completes() {
        use eggsec::wireless::active::ActiveWirelessAttackResult;

        let mut tab = WirelessTab::new();
        let result = ActiveWirelessAttackResult {
            interface: "wlan0".to_string(),
            attack_type: "deauth".to_string(),
            target_bssid: Some("AA:BB:CC:DD:EE:FF".to_string()),
            target_client: None,
            frames_sent: 100,
            duration_secs: 10,
            dry_run: true,
            findings: Vec::new(),
            raw_output: None,
            recommendations: vec!["Enable 802.11w (PMF) if supported.".to_string()],
        };

        tab.set_active_results(result);
        assert_eq!(tab.state, AppState::Completed);
        assert!(tab.active_results.is_some());
    }

    #[test]
    fn test_toggle_active_mode_clears_inputs_when_off() {
        let mut tab = WirelessTab::new();
        tab.active_mode = true;
        tab.active_inputs.fields[0].value = "AA:BB:CC:DD:EE:FF".to_string();
        tab.active_inputs.fields[1].value = "11:22:33:44:55:66".to_string();

        tab.toggle_active_mode();
        assert!(!tab.active_mode);
        assert_eq!(tab.active_inputs.fields[0].value, "");
        assert_eq!(tab.active_inputs.fields[1].value, "");
    }

    #[test]
    fn test_toggle_dry_run_flips_state() {
        let mut tab = WirelessTab::new();
        assert!(tab.dry_run);
        tab.toggle_dry_run();
        assert!(!tab.dry_run);
        tab.toggle_dry_run();
        assert!(tab.dry_run);
    }

    #[test]
    fn test_start_active_attack_transitions_to_running() {
        let mut tab = WirelessTab::new();
        tab.active_mode = true;
        tab.inputs.fields[0].value = "wlan0".to_string();
        tab.active_inputs.fields[0].value = "AA:BB:CC:DD:EE:FF".to_string();
        tab.focus_area = WirelessFocusArea::ActiveConfig;
        tab.active_inputs.blur();

        tab.start_active_attack();
        assert_eq!(tab.state, AppState::Running);
    }

    #[test]
    fn test_start_active_attack_noop_when_invalid() {
        let mut tab = WirelessTab::new();
        tab.active_mode = true;
        tab.inputs.fields[0].value = "".to_string();

        tab.start_active_attack();
        assert_eq!(tab.state, AppState::Idle);
    }

    #[test]
    fn test_handle_enter_in_active_config_starts_attack() {
        let mut tab = WirelessTab::new();
        tab.active_mode = true;
        tab.inputs.fields[0].value = "wlan0".to_string();
        tab.active_inputs.fields[0].value = "AA:BB:CC:DD:EE:FF".to_string();
        tab.focus_area = WirelessFocusArea::ActiveConfig;
        tab.active_inputs.blur();

        tab.handle_enter();
        assert_eq!(tab.state, AppState::Running);
    }

    #[test]
    fn test_handle_enter_in_active_config_invalid_blurs_inputs() {
        let mut tab = WirelessTab::new();
        tab.active_mode = true;
        tab.inputs.fields[0].value = "".to_string();
        tab.focus_area = WirelessFocusArea::ActiveConfig;
        tab.active_inputs.focus(0);

        tab.handle_enter();
        assert_eq!(tab.state, AppState::Idle);
        assert!(!tab.active_inputs.is_focused());
    }

    #[test]
    fn test_e2e_active_flow_handle_enter_build_task_set_results() {
        use crate::app::task_management::TaskBuilder;
        use eggsec::wireless::active::ActiveWirelessAttackResult;

        let mut tab = WirelessTab::new();
        tab.active_mode = true;
        tab.inputs.fields[0].value = "wlan0".to_string();
        tab.active_inputs.fields[0].value = "AA:BB:CC:DD:EE:FF".to_string();
        tab.dry_run = true;
        tab.focus_area = WirelessFocusArea::ActiveConfig;
        tab.active_inputs.blur();

        tab.handle_enter();
        assert_eq!(tab.state, AppState::Running);
        assert!(tab.active_results.is_none());
        assert!(tab.results_view.is_empty());

        let task = tab.build_run_request().expect("run request present");
        match task.task_kind {
            eggsec_runtime::request::TaskKind::WirelessActive(params) => {
                assert_eq!(params.interface.as_deref(), Some("wlan0"));
                assert_eq!(params.target_bssid.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
            }
            _ => panic!("expected WirelessActive"),
        }

        let result = ActiveWirelessAttackResult {
            interface: "wlan0".to_string(),
            attack_type: "deauth".to_string(),
            target_bssid: Some("AA:BB:CC:DD:EE:FF".to_string()),
            target_client: None,
            frames_sent: 100,
            duration_secs: 5,
            dry_run: true,
            findings: vec![],
            raw_output: None,
            recommendations: vec!["Enable 802.11w".to_string()],
        };
        tab.set_active_results(result);

        assert_eq!(tab.state, AppState::Completed);
        assert!(tab.active_results.is_some());
        let content = tab.results_view.get_content();
        assert!(content.contains("Active Attack: deauth"));
        assert!(content.contains("Dry Run: true"));
        assert!(content.contains("Frames Sent: 100"));
    }
}
