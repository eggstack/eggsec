//! Dedicated BLE discovery tab (separate from the Wireless Wi‑Fi / LAN multiplexer).

use crate::app::tab_error::TabError;
use crate::components::visual::{rssi_bar_lines, RssiBarItem};
use crate::components::{empty_state_paragraph, ProgressGauge, ScrollableText};
use crate::tabs::wireless_device::{
    ble_scan_request, packet_filter_for_ble_address, packet_handoff_for_interface, PacketHandoff,
};
use crate::tabs::{AppState, TabInput, TabRender, TabState};
use crate::tc;
use eggsec::wireless::{BleDevice, BleScanResult};
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::{
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
    Frame,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BleFocus {
    Results,
}

pub struct BleTab {
    pub ble_results: Option<BleScanResult>,
    pub progress: ProgressGauge,
    pub state: AppState,
    pub results_view: ScrollableText,
    pub focus: BleFocus,
    pub selected_device: Option<usize>,
    pub device_count: usize,
    pub error: Option<TabError>,
}

impl BleTab {
    pub fn new() -> Self {
        Self {
            ble_results: None,
            progress: ProgressGauge::new("BLE scan..."),
            state: AppState::Idle,
            results_view: ScrollableText::new("Results"),
            focus: BleFocus::Results,
            selected_device: None,
            device_count: 0,
            error: None,
        }
    }

    pub fn set_ble_results(&mut self, result: BleScanResult) {
        self.ble_results = Some(result);
        self.state = AppState::Completed;
        if self.selected_device.is_none() && self.device_count > 0 {
            self.selected_device = Some(0);
        }
        self.rebuild_results_view();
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
        self.rebuild_results_view();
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
        self.rebuild_results_view();
    }

    fn selected_device_entry(&self) -> Option<&BleDevice> {
        let idx = self.selected_device?;
        self.ble_results.as_ref()?.devices.get(idx)
    }

    pub fn device_target_run_request(&self) -> Option<eggsec_runtime::RunRequest> {
        if self.state == AppState::Running {
            return None;
        }
        let dev = self.selected_device_entry()?;
        // Re-run passive BLE discovery (existing `ble-scan` operation).
        let _ = dev;
        Some(ble_scan_request(10))
    }

    pub fn packet_handoff(&self, fallback_interface: &str) -> Option<PacketHandoff> {
        let dev = self.selected_device_entry()?;
        Some(packet_handoff_for_interface(
            fallback_interface,
            &packet_filter_for_ble_address(&dev.address),
        ))
    }

    fn rebuild_results_view(&mut self) {
        self.results_view.clear();
        let Some(ref result) = self.ble_results else {
            self.device_count = 0;
            return;
        };
        self.device_count = result.devices.len();
        self.results_view.add_line(Line::from(format!(
            "BLE: {} device(s) · platform {}",
            result.devices.len(),
            result.platform
        )));
        let named = result
            .devices
            .iter()
            .filter(|d| d.name.as_ref().is_some_and(|n| !n.is_empty()))
            .count();
        let rssi_values: Vec<i32> = result.devices.iter().filter_map(|d| d.rssi).collect();
        if !rssi_values.is_empty() {
            let min = rssi_values.iter().copied().min().unwrap_or(0);
            let max = rssi_values.iter().copied().max().unwrap_or(0);
            let avg = rssi_values.iter().sum::<i32>() / rssi_values.len() as i32;
            self.results_view.add_line(Line::from(format!(
                "Signal summary: named {named} · RSSI min {min} · max {max} · avg {avg} dBm"
            )));
        } else {
            self.results_view.add_line(Line::from(format!(
                "Signal summary: named {named} · RSSI n/a"
            )));
        }
        self.results_view
            .add_line(Line::from("j/k select · Enter rescan · p packet capture"));
        for (i, d) in result.devices.iter().enumerate() {
            let name = d.name.as_deref().unwrap_or("<unknown>");
            let selected = self.selected_device == Some(i);
            let prefix = if selected { "> " } else { "  " };
            let style = if selected {
                Style::default()
                    .fg(tc!(selected_text))
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(tc!(success))
            };
            self.results_view.add_line(Line::from(vec![Span::styled(
                format!("{prefix}{} {}", d.address, name),
                style,
            )]));
        }
    }

    pub fn start(&mut self) {
        self.state = AppState::Running;
        self.progress.current = 0;
        self.ble_results = None;
        self.results_view.clear();
        self.error = None;
        self.device_count = 0;
        self.selected_device = None;
    }

    pub fn stop(&mut self) {
        self.state = AppState::Idle;
    }
}

impl Default for BleTab {
    fn default() -> Self {
        Self::new()
    }
}

impl TabState for BleTab {
    fn state(&self) -> AppState {
        self.state.clone()
    }

    fn progress(&self) -> f64 {
        self.progress.percent() as f64
    }

    fn reset(&mut self) {
        self.state = AppState::Idle;
        self.ble_results = None;
        self.progress.current = 0;
        self.results_view.clear();
        self.error = None;
        self.selected_device = None;
        self.device_count = 0;
    }

    fn set_error(&mut self, error: TabError) {
        self.state = AppState::Error(error.message());
        self.error = Some(error);
    }
}

impl TabRender for BleTab {
    fn render(&self, f: &mut Frame, area: Rect, _insert_mode: bool) {
        let block = Block::default()
            .borders(Borders::ALL)
            .title(" BLE discovery · passive scan ")
            .border_style(Style::default().fg(tc!(border)));
        let inner = block.inner(area);
        f.render_widget(block, area);

        if self.state == AppState::Running {
            self.progress.render(f, inner);
        } else if let Some(ref err) = self.error {
            let p = Paragraph::new(format!("Error: {}", err.message()))
                .style(Style::default().fg(tc!(error)));
            f.render_widget(p, inner);
        } else if !self.results_view.is_empty() {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(12), Constraint::Min(0)])
                .split(inner);
            let chart_area = chunks.first().copied().unwrap_or(inner);
            let list_area = chunks.get(1).copied().unwrap_or(inner);

            if let Some(ref result) = self.ble_results {
                let items: Vec<RssiBarItem<'_>> = result
                    .devices
                    .iter()
                    .map(|d| {
                        let label = d.name.as_deref().unwrap_or(&d.address);
                        RssiBarItem {
                            label,
                            rssi_dbm: d.rssi,
                        }
                    })
                    .collect();
                let lines = rssi_bar_lines("BLE signal strength", &items, self.selected_device, 8);
                let chart = Paragraph::new(lines).block(
                    Block::default()
                        .borders(Borders::BOTTOM)
                        .border_style(Style::default().fg(tc!(border))),
                );
                f.render_widget(chart, chart_area);
            }
            self.results_view.render(f, list_area, Some(tc!(success)));
        } else {
            let placeholder = empty_state_paragraph(
                "BLE",
                "Enter to start passive BLE scan (bluetoothctl / system_profiler)",
            );
            f.render_widget(placeholder, inner);
        }
    }
}

impl TabInput for BleTab {
    fn handle_focus_next(&mut self) {}

    fn handle_focus_prev(&mut self) {}

    fn handle_char(&mut self, _c: char) {}

    fn handle_backspace(&mut self) {}

    fn handle_left(&mut self) -> bool {
        false
    }

    fn handle_right(&mut self) -> bool {
        false
    }

    fn is_input_focused(&self) -> bool {
        false
    }

    fn handle_enter(&mut self) {
        if self.is_running() {
            return;
        }
        if self.device_count > 0 {
            self.start();
            return;
        }
        self.start();
    }

    fn handle_escape(&mut self) {
        if self.is_running() {
            self.stop();
        }
    }

    fn handle_up(&mut self) {
        if self.is_running() {
            return;
        }
        if self.device_count > 0 {
            self.select_prev_device();
        } else {
            self.results_view.scroll_up(1);
        }
    }

    fn handle_down(&mut self) {
        if self.is_running() {
            return;
        }
        if self.device_count > 0 {
            self.select_next_device();
        } else {
            self.results_view.scroll_down(1);
        }
    }

    fn primary_target(&self) -> Option<String> {
        None
    }
}
