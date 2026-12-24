use crate::app::tab_error::TabError;
#[cfg(feature = "packet-inspection")]
use crate::components::visual::{protocol_counts_from_packet_infos, protocol_mix_lines};
use crate::components::{empty_state_paragraph, InputField, InputGroup, ScrollableText, Selector};
use crate::tabs::core::render_input_fields;
use crate::tabs::{AppState, TabInput, TabRender, TabState};
use crate::tc;
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::Style,
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
    Frame,
};

#[derive(Clone, Copy, PartialEq)]
pub enum PacketView {
    Capture,
    Send,
    Dump,
    Icmp,
    Traceroute,
    Interfaces,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CaptureResultsFocus {
    PacketList,
    Decode,
}

pub struct PacketTab {
    pub view_selector: Selector,
    pub inputs: InputGroup,
    pub results: Vec<String>,
    pub current_view: PacketView,
    pub state: AppState,
    pub results_view: ScrollableText,
    pub decode_view: ScrollableText,
    pub is_root: bool,
    pub capture_live_ready: bool,
    pub error: Option<TabError>,
    #[cfg(feature = "packet-inspection")]
    pub capture_packets: Vec<eggsec::packet::PacketInfo>,
    #[cfg(feature = "packet-inspection")]
    pub selected_packet: Option<usize>,
    #[cfg(feature = "packet-inspection")]
    capture_focus: CaptureResultsFocus,
    #[cfg(feature = "packet-inspection")]
    capture_summary: Option<(usize, Option<String>)>,
}

impl PacketTab {
    pub fn new() -> Self {
        let view_selector = Selector::new("Tool").simple_items(vec![
            "Capture",
            "Send",
            "Dump",
            "ICMP Echo",
            "Traceroute",
            "Interfaces",
        ]);

        let inputs = InputGroup::new()
            .add(InputField::new("Target / Interface"))
            .add(InputField::new("Filter / Port"))
            .add(InputField::new("Max Packets (default: 100)").with_value("100"))
            .add(InputField::new("Output File (optional)"));

        // Root detection is a plain euid probe in the engine, so it is safe to
        // call in every build. Compiling it out made `can_run()` fail even
        // under `sudo` for the privilege-free interface listing.
        let is_root = eggsec::platform::is_root();
        let capture_live_ready = eggsec::platform::capture_live_ready();

        Self {
            view_selector,
            inputs,
            results: Vec::new(),
            current_view: PacketView::Capture,
            state: AppState::Idle,
            results_view: ScrollableText::new("Packets"),
            decode_view: ScrollableText::new("Decode"),
            is_root,
            capture_live_ready,
            error: None,
            #[cfg(feature = "packet-inspection")]
            capture_packets: Vec::new(),
            #[cfg(feature = "packet-inspection")]
            selected_packet: None,
            #[cfg(feature = "packet-inspection")]
            capture_focus: CaptureResultsFocus::PacketList,
            #[cfg(feature = "packet-inspection")]
            capture_summary: None,
        }
    }

    /// Whether the selected view needs elevated privileges. Listing network
    /// interfaces reads nothing privileged, so `Interfaces` stays runnable as
    /// an unprivileged user.
    pub fn privileges_required(&self) -> bool {
        if matches!(self.current_view, PacketView::Interfaces) {
            return false;
        }
        #[cfg(feature = "packet-inspection")]
        if self.current_view == PacketView::Capture
            && eggsec::fixture_gate::packet_capture_demo_active(self.target())
        {
            return false;
        }
        true
    }

    fn has_required_privilege(&self) -> bool {
        if !self.privileges_required() {
            return true;
        }
        if self.current_view == PacketView::Capture {
            return self.capture_live_ready;
        }
        self.is_root || eggsec::platform::has_cap_net_raw()
    }

    fn privilege_error_lines(&self) -> Vec<Line<'static>> {
        let fix = eggsec::platform::packet_capture_privilege_fix();
        if self.current_view == PacketView::Capture {
            vec![
                Line::from(vec![
                    Span::styled("Error: ", Style::default().fg(tc!(error))),
                    Span::raw("Capture privilege missing for live capture."),
                ]),
                Line::from(""),
                Line::from(fix.to_string()),
            ]
        } else {
            vec![
                Line::from(vec![
                    Span::styled("Error: ", Style::default().fg(tc!(error))),
                    Span::raw("Root or CAP_NET_RAW required for this packet operation."),
                ]),
                Line::from(""),
                Line::from("Run with sudo or grant CAP_NET_RAW for raw send/traceroute paths."),
            ]
        }
    }

    pub fn target(&self) -> &str {
        self.inputs
            .fields
            .first()
            .map(|f| f.value.as_str())
            .unwrap_or("")
    }

    pub fn filter(&self) -> &str {
        self.inputs
            .fields
            .get(1)
            .map(|f| f.value.as_str())
            .unwrap_or("")
    }

    pub fn max_packets(&self) -> usize {
        self.inputs
            .fields
            .get(2)
            .and_then(|f| f.value.parse().ok())
            .unwrap_or(100)
    }

    pub fn output_file(&self) -> Option<&str> {
        let v = self
            .inputs
            .fields
            .get(3)
            .map(|f| f.value.as_str())
            .unwrap_or("");
        if v.is_empty() {
            None
        } else {
            Some(v)
        }
    }

    /// Prefill capture view after Wireless/BLE device selection (`p` handoff).
    #[cfg(feature = "packet-inspection")]
    pub fn apply_capture_handoff(&mut self, interface: &str, filter: &str) {
        self.current_view = PacketView::Capture;
        self.view_selector.select_by_value("Capture");
        if let Some(field) = self.inputs.fields.first_mut() {
            field.value = interface.to_string();
        }
        if let Some(field) = self.inputs.fields.get_mut(1) {
            field.value = filter.to_string();
        }
        self.state = AppState::Idle;
        self.results_view.clear();
        self.error = None;
    }

    pub fn run_interfaces(&mut self) {
        self.results_view.clear();

        #[cfg(all(feature = "packet-inspection", unix))]
        {
            use pnet::datalink;
            let interfaces = datalink::interfaces();

            self.results_view.add_line(Line::from(vec![Span::styled(
                "Available Network Interfaces",
                Style::default().fg(tc!(accent)),
            )]));
            self.results_view.add_line(Line::from(""));

            for iface in interfaces {
                let ips: Vec<String> = iface.ips.iter().map(|ip| format!("{}", ip)).collect();
                let name = iface.name.clone();
                self.results_view.add_line(Line::from(vec![
                    Span::styled(name, Style::default().fg(tc!(info))),
                    Span::raw(format!(" - {}", ips.join(", "))),
                ]));
            }
        }

        #[cfg(not(all(feature = "packet-inspection", unix)))]
        {
            self.results_view.add_line(Line::from(vec![
                Span::styled("Error: ", Style::default().fg(tc!(error))),
                Span::raw("Packet inspection not available on this platform."),
            ]));
        }

        self.state = AppState::Completed;
    }

    pub fn set_send_results(&mut self, packets_sent: u32, bytes_sent: u64) {
        use ratatui::style::Style;
        use ratatui::text::{Line, Span};

        self.results_view.clear();

        self.results_view.add_line(Line::from(vec![Span::styled(
            "Packet Send Complete",
            Style::default().fg(tc!(accent)),
        )]));
        self.results_view.add_line(Line::from(""));

        self.results_view.add_line(Line::from(vec![
            Span::styled("Packets sent: ", Style::default().fg(tc!(info))),
            Span::raw(packets_sent.to_string()),
        ]));
        self.results_view.add_line(Line::from(vec![
            Span::styled("Bytes sent: ", Style::default().fg(tc!(info))),
            Span::raw(bytes_sent.to_string()),
        ]));

        self.state = AppState::Completed;
    }

    #[cfg(feature = "packet-inspection")]
    pub fn set_capture_results(
        &mut self,
        packets_captured: usize,
        output_file: Option<String>,
        packets: Vec<eggsec::packet::PacketInfo>,
    ) {
        use ratatui::style::{Modifier, Style};
        use ratatui::text::{Line, Span};

        #[cfg(feature = "packet-inspection")]
        {
            self.capture_packets = packets;
            self.capture_summary = Some((packets_captured, output_file.clone()));
            if self.selected_packet.is_none() && !self.capture_packets.is_empty() {
                self.selected_packet = Some(0);
            }
            self.refresh_capture_list_view(packets_captured, output_file.as_deref());
            self.refresh_decode_view();
        }

        self.state = AppState::Completed;
    }

    #[cfg(not(feature = "packet-inspection"))]
    pub fn set_capture_results(&mut self, packets_captured: usize, output_file: Option<String>) {
        use ratatui::style::Style;
        use ratatui::text::{Line, Span};

        self.results_view.clear();
        self.results_view.add_line(Line::from(vec![Span::styled(
            "Packet Capture Complete",
            Style::default().fg(tc!(accent)),
        )]));
        self.results_view.add_line(Line::from(vec![
            Span::styled("Packets captured: ", Style::default().fg(tc!(info))),
            Span::raw(packets_captured.to_string()),
        ]));
        if let Some(file) = output_file {
            self.results_view.add_line(Line::from(vec![
                Span::styled("Output file: ", Style::default().fg(tc!(info))),
                Span::raw(file),
            ]));
        }
        self.state = AppState::Completed;
    }

    #[cfg(feature = "packet-inspection")]
    fn refresh_capture_list_view(&mut self, packets_captured: usize, output_file: Option<&str>) {
        use ratatui::style::{Modifier, Style};
        use ratatui::text::{Line, Span};

        self.results_view.clear();
        self.results_view.add_line(Line::from(vec![Span::styled(
            format!(
                "Capture · {} packet(s){}",
                packets_captured,
                output_file
                    .map(|f| format!(" · saved {f}"))
                    .unwrap_or_default()
            ),
            Style::default().fg(tc!(accent)),
        )]));
        self.results_view
            .add_line(Line::from("j/k select · Tab list/decode · Enter inspect"));
        self.results_view.add_line(Line::from(vec![
            Span::styled(format!("{:>4}  ", "No."), Style::default().fg(tc!(warning))),
            Span::styled("Summary", Style::default().fg(tc!(warning))),
        ]));
        for (i, pkt) in self.capture_packets.iter().enumerate() {
            let selected = self.selected_packet == Some(i);
            let prefix = if selected { "▸" } else { " " };
            let style = if selected {
                Style::default()
                    .fg(tc!(selected_text))
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            let ts = pkt.timestamp.format("%H:%M:%S");
            self.results_view.add_line(Line::from(vec![
                Span::styled(format!("{prefix}{:>3} {ts} ", i + 1), style),
                Span::styled(pkt.summary(), style),
            ]));
        }
    }

    #[cfg(feature = "packet-inspection")]
    fn refresh_decode_view(&mut self) {
        use ratatui::text::Line;

        self.decode_view.clear();
        let Some(idx) = self.selected_packet else {
            self.decode_view
                .add_line(Line::from("Select a packet in the list"));
            return;
        };
        let Some(pkt) = self.capture_packets.get(idx) else {
            return;
        };
        for line in eggsec::packet::format_decoded_lines(pkt) {
            self.decode_view.add_line(Line::from(line));
        }
    }

    pub fn set_traceroute_results(&mut self, hops: Vec<eggsec::dispatch::TracerouteHopResult>) {
        use ratatui::style::Style;
        use ratatui::text::{Line, Span};

        self.results_view.clear();

        self.results_view.add_line(Line::from(vec![Span::styled(
            "Traceroute Results",
            Style::default().fg(tc!(accent)),
        )]));
        self.results_view.add_line(Line::from(""));

        for hop in hops {
            let addr = hop.address.unwrap_or_else(|| "*".to_string());
            let rtt = hop
                .rtt_ms
                .map(|ms| format!("{:.2} ms", ms))
                .unwrap_or_else(|| "timeout".to_string());
            self.results_view
                .add_line(Line::from(format!("{:2}  {}  {}", hop.hop, addr, rtt)));
        }

        self.state = AppState::Completed;
    }

    pub fn run_traceroute(&mut self) {
        self.results_view.clear();

        let target = self.target().to_string();
        if target.is_empty() {
            self.results_view.add_line(Line::from(vec![
                Span::styled("Error: ", Style::default().fg(tc!(error))),
                Span::raw("Target is required"),
            ]));
            self.state = AppState::Idle;
            return;
        }

        self.results_view.add_line(Line::from(vec![
            Span::styled("Traceroute to ", Style::default().fg(tc!(accent))),
            Span::raw(target.clone()),
        ]));
        self.results_view.add_line(Line::from(
            "Note: Traceroute requires root and running in async context",
        ));
        self.results_view.add_line(Line::from(""));
        self.results_view.add_line(Line::from(format!(
            "Use CLI for traceroute: eggsec packet traceroute {}",
            target
        )));

        self.state = AppState::Completed;
    }

    pub fn run_icmp(&mut self) {
        self.results_view.clear();

        let target = self.target().to_string();
        if target.is_empty() {
            self.results_view.add_line(Line::from(vec![
                Span::styled("Error: ", Style::default().fg(tc!(error))),
                Span::raw("Target host is required"),
            ]));
            self.state = AppState::Idle;
            return;
        }

        self.results_view.add_line(Line::from(vec![
            Span::styled("ICMP Echo (Ping) to ", Style::default().fg(tc!(accent))),
            Span::raw(target.clone()),
        ]));
        self.results_view
            .add_line(Line::from("Note: ICMP requires root/admin privileges"));
        self.results_view.add_line(Line::from(""));
        self.results_view.add_line(Line::from(format!(
            "Use CLI for ICMP: eggsec icmp {}",
            target
        )));

        self.state = AppState::Completed;
    }

    pub fn run_capture(&mut self) {
        self.results_view.clear();

        #[cfg(all(feature = "packet-inspection", unix))]
        {
            let target = self.target();
            if target.is_empty() {
                self.results_view.add_line(Line::from(vec![
                    Span::styled("Error: ", Style::default().fg(tc!(error))),
                    Span::raw("Interface name is required"),
                ]));
                self.state = AppState::Idle;
                return;
            }

            self.results_view.add_line(Line::from(format!(
                "Starting capture on interface: {}",
                target
            )));
            self.results_view
                .add_line(Line::from("Note: Live capture requires root privileges"));
            self.results_view.add_line(Line::from(""));
            self.results_view
                .add_line(Line::from(format!("Max packets: {}", self.max_packets())));
        }

        #[cfg(not(all(feature = "packet-inspection", unix)))]
        {
            self.results_view.add_line(Line::from(vec![
                Span::styled("Error: ", Style::default().fg(tc!(error))),
                Span::raw("Packet inspection not available on this platform."),
            ]));
        }

        self.state = AppState::Completed;
    }

    pub fn run_send(&mut self) {
        self.results_view.clear();

        let target = self.target().to_string();
        if target.is_empty() {
            self.results_view.add_line(Line::from(vec![
                Span::styled("Error: ", Style::default().fg(tc!(error))),
                Span::raw("Target is required"),
            ]));
            self.state = AppState::Idle;
            return;
        }

        self.results_view.add_line(Line::from(vec![
            Span::styled("Send packets to ", Style::default().fg(tc!(accent))),
            Span::raw(target.clone()),
        ]));
        self.results_view.add_line(Line::from(
            "Note: Packet sending requires root and running in async context",
        ));
        self.results_view.add_line(Line::from(""));
        self.results_view.add_line(Line::from(format!(
            "Use CLI for packet sending: eggsec packet send {} --dst-port {}",
            target,
            self.filter()
        )));

        self.state = AppState::Completed;
    }

    pub fn run_dump(&mut self) {
        self.results_view.clear();

        let target = self.target().to_string();
        if target.is_empty() {
            self.results_view.add_line(Line::from(vec![
                Span::styled("Error: ", Style::default().fg(tc!(error))),
                Span::raw("Input file is required"),
            ]));
            self.state = AppState::Idle;
            return;
        }

        #[cfg(feature = "packet-inspection")]
        {
            use eggsec::packet::hexdump;
            use std::fs::File;
            use std::io::Read;

            match File::open(&target) {
                Ok(mut file) => {
                    let mut buffer = Vec::new();
                    if file.read_to_end(&mut buffer).is_ok() {
                        let dump = hexdump(&buffer);
                        self.results_view.add_line(Line::from(vec![
                            Span::styled("Hexdump: ", Style::default().fg(tc!(accent))),
                            Span::raw(target),
                        ]));
                        self.results_view.add_line(Line::from(""));
                        for line in dump.lines().take(100) {
                            self.results_view.add_line(Line::from(line.to_string()));
                        }
                    } else {
                        self.results_view.add_line(Line::from(vec![
                            Span::styled("Error: ", Style::default().fg(tc!(error))),
                            Span::raw("Failed to read file"),
                        ]));
                    }
                }
                Err(e) => {
                    self.results_view.add_line(Line::from(vec![
                        Span::styled("Error: ", Style::default().fg(tc!(error))),
                        Span::raw(format!("Failed to open file: {}", e)),
                    ]));
                }
            }
        }

        #[cfg(not(feature = "packet-inspection"))]
        {
            self.results_view.add_line(Line::from(vec![
                Span::styled("Error: ", Style::default().fg(tc!(error))),
                Span::raw("Packet inspection not available on this platform."),
            ]));
        }

        self.state = AppState::Completed;
    }

    pub fn execute(&mut self) {
        if !self.can_run() {
            self.state = AppState::Error(if self.current_view == PacketView::Capture {
                "Capture privilege missing".to_string()
            } else {
                "Root privileges required".to_string()
            });
            return;
        }

        match self.current_view {
            PacketView::Capture | PacketView::Send | PacketView::Traceroute => {
                self.results_view.clear();
                #[cfg(feature = "packet-inspection")]
                {
                    self.decode_view.clear();
                    self.capture_packets.clear();
                    self.selected_packet = None;
                }
                self.state = AppState::Running;
            }
            PacketView::Dump => {
                self.state = AppState::Running;
                self.run_dump();
            }
            PacketView::Icmp => {
                self.state = AppState::Running;
                self.run_icmp();
            }
            PacketView::Interfaces => {
                self.state = AppState::Running;
                self.run_interfaces();
            }
        }
    }

    #[cfg(feature = "packet-inspection")]
    fn has_capture_inspector(&self) -> bool {
        self.current_view == PacketView::Capture && !self.capture_packets.is_empty()
    }

    #[cfg(feature = "packet-inspection")]
    fn select_relative_packet(&mut self, delta: isize) {
        if self.capture_packets.is_empty() {
            return;
        }
        let len = self.capture_packets.len();
        let idx = self.selected_packet.unwrap_or(0);
        let next = (idx as isize + delta).rem_euclid(len as isize) as usize;
        self.selected_packet = Some(next);
        if let Some((count, ref file)) = self.capture_summary.clone() {
            self.refresh_capture_list_view(count, file.as_deref());
        }
        self.refresh_decode_view();
    }

    pub fn can_run(&mut self) -> bool {
        if self.privileges_required() && !self.has_required_privilege() {
            self.results_view.clear();
            for line in self.privilege_error_lines() {
                self.results_view.add_line(line);
            }
            return false;
        }
        true
    }
}

impl Default for PacketTab {
    fn default() -> Self {
        Self::new()
    }
}

impl TabState for PacketTab {
    #[cfg(test)]
    fn set_state(&mut self, state: AppState) {
        self.state = state;
    }

    fn state(&self) -> AppState {
        self.state.clone()
    }

    fn progress(&self) -> f64 {
        0.0
    }

    fn has_selector_open(&self) -> bool {
        self.view_selector.is_open()
    }

    fn reset(&mut self) {
        self.state = AppState::Idle;
        self.results.clear();
        self.results_view.clear();
        self.decode_view.clear();
        #[cfg(feature = "packet-inspection")]
        {
            self.capture_packets.clear();
            self.selected_packet = None;
            self.capture_focus = CaptureResultsFocus::PacketList;
        }
        self.error = None;
        for field in &mut self.inputs.fields {
            field.clear();
        }
        self.inputs
            .set_field_value("Max Packets (default: 100)", "100");
        self.inputs.blur();
        self.current_view = PacketView::Capture;
        self.view_selector.select(0);
        self.view_selector.cancel();
        self.view_selector.blur();
    }

    fn set_error(&mut self, error: TabError) {
        self.state = AppState::Error(error.message());
        self.error = Some(error);
    }
}

impl TabRender for PacketTab {
    fn breadcrumb(&self) -> Option<Vec<&'static str>> {
        let view_name = match self.current_view {
            PacketView::Capture => "Capture",
            PacketView::Send => "Send",
            PacketView::Dump => "Dump",
            PacketView::Icmp => "ICMP Echo",
            PacketView::Traceroute => "Traceroute",
            PacketView::Interfaces => "Interfaces",
        };
        Some(vec!["Packet", view_name])
    }

    fn render(&self, f: &mut Frame, area: Rect, _insert_mode: bool) {
        if let Some(ref err) = self.error {
            crate::tabs::core::render_error_block(f, area, "Packet - Error", err);
            return;
        }

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Length(15),
                Constraint::Min(0),
            ])
            .split(area);

        let selector_area = chunks.first().copied().unwrap_or(area);
        let input_area = chunks.get(1).copied().unwrap_or(area);
        let results_area = chunks.get(2).copied().unwrap_or(area);

        self.view_selector.render(f, selector_area);

        let config_block = Block::default()
            .borders(Borders::ALL)
            .title(" Configuration ")
            .border_style(Style::default().fg(
                if self.view_selector.is_focused() || self.inputs.is_focused() {
                    tc!(border_focused)
                } else {
                    tc!(border)
                },
            ));
        let config_inner = config_block.inner(input_area);
        f.render_widget(config_block, input_area);

        let input_chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Length(3),
                Constraint::Length(3),
                Constraint::Length(3),
            ])
            .split(config_inner);

        render_input_fields(f, &input_chunks, &self.inputs, false);

        if self.privileges_required() && !self.has_required_privilege() {
            let warning_text = if self.current_view == PacketView::Capture {
                "Warning: Capture privilege missing (see doctor fix for one-time setup)"
            } else {
                "Warning: Root or CAP_NET_RAW required for this packet operation"
            };
            let warning = Paragraph::new(warning_text).style(Style::default().fg(tc!(warning)));
            f.render_widget(
                warning,
                Rect {
                    x: config_inner.x,
                    y: config_inner.y + 12,
                    width: config_inner.width,
                    height: 1,
                },
            );
        }

        #[cfg(feature = "packet-inspection")]
        if self.has_capture_inspector() {
            let rows = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(if self.capture_packets.is_empty() {
                        0
                    } else {
                        6
                    }),
                    Constraint::Min(0),
                ])
                .split(results_area);
            let mix_area = rows.first().copied().unwrap_or(results_area);
            let body_area = rows.get(1).copied().unwrap_or(results_area);

            if !self.capture_packets.is_empty() {
                let counts = protocol_counts_from_packet_infos(&self.capture_packets);
                let mix_lines = protocol_mix_lines(&counts, mix_area.width);
                let mix_block = Block::default()
                    .borders(Borders::BOTTOM)
                    .border_style(Style::default().fg(tc!(border)));
                f.render_widget(Paragraph::new(mix_lines).block(mix_block), mix_area);
            }

            let cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
                .split(body_area);
            let list_area = cols.first().copied().unwrap_or(body_area);
            let decode_area = cols.get(1).copied().unwrap_or(body_area);
            self.results_view.render(f, list_area, None);
            self.decode_view.render(f, decode_area, None);
        } else if !self.results_view.is_empty() {
            self.results_view.render(f, results_area, None);
        } else {
            let placeholder = empty_state_paragraph(
                "Results",
                "Select a tool, enter parameters, and press Enter to run",
            );
            f.render_widget(placeholder, results_area);
        }

        #[cfg(not(feature = "packet-inspection"))]
        if !self.results_view.is_empty() {
            self.results_view.render(f, results_area, None);
        } else {
            let placeholder = empty_state_paragraph(
                "Results",
                "Select a tool, enter parameters, and press Enter to run",
            );
            f.render_widget(placeholder, results_area);
        }
    }

    fn render_overlays(&self, f: &mut Frame, area: Rect) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Length(15),
                Constraint::Min(0),
            ])
            .split(area);
        let selector_area = chunks.first().copied().unwrap_or(area);
        if let Some(dropdown) = self
            .view_selector
            .dropdown_info(selector_area, f.area().height)
        {
            dropdown.render(f);
        }
    }
}

impl TabInput for PacketTab {
    fn ensure_input_focus(&mut self) {
        // This tab opens on its tool selector, not on the inputs. Without this
        // the tab entry left *nothing* focused (neither the selector nor an
        // input field), so no key could reach any control.
        if !self.view_selector.is_focused() && !self.inputs.is_focused() {
            self.view_selector.focus();
        }
    }

    fn stop(&mut self) {
        if self.state == AppState::Running {
            self.state = AppState::Idle;
        }
    }

    fn handle_focus_next(&mut self) {
        if self.is_running() {
            return;
        }
        #[cfg(feature = "packet-inspection")]
        if self.has_capture_inspector() {
            self.capture_focus = match self.capture_focus {
                CaptureResultsFocus::PacketList => CaptureResultsFocus::Decode,
                CaptureResultsFocus::Decode => CaptureResultsFocus::PacketList,
            };
            return;
        }
        if self.view_selector.is_focused() {
            self.view_selector.blur();
            self.inputs.focus_next();
        } else if self.inputs.is_focused() {
            self.inputs.focus_next();
            if self.inputs.is_focused() {
                self.inputs.blur();
                self.view_selector.focus();
            }
        } else {
            self.view_selector.focus();
        }
    }

    fn handle_focus_prev(&mut self) {
        if self.is_running() {
            return;
        }
        if self.view_selector.is_focused() {
            self.view_selector.blur();
            self.inputs.focus_prev();
        } else if self.inputs.is_focused() {
            self.inputs.blur();
            self.view_selector.focus();
        } else {
            self.view_selector.focus();
        }
    }

    fn handle_char(&mut self, c: char) {
        if !self.is_running() {
            if self.view_selector.is_focused() {
                self.view_selector.handle_char(c);
            } else {
                self.inputs.insert(c);
            }
        }
    }

    fn handle_backspace(&mut self) {
        if !self.is_running() {
            if self.view_selector.is_focused() {
                self.view_selector.handle_backspace();
            } else {
                self.inputs.backspace();
            }
        }
    }

    fn handle_paste(&mut self, text: &str) {
        if !self.is_running() && !self.view_selector.is_focused() {
            self.inputs.paste(text);
        }
    }

    fn handle_copy(&mut self) -> Option<String> {
        if self.is_running() {
            return None;
        }
        if !self.view_selector.is_focused() && self.inputs.is_focused() {
            self.inputs.get_focused_value()
        } else {
            Some(self.results_view.get_content())
        }
    }

    fn handle_word_forward(&mut self) {
        if self.is_running() {
            return;
        }
        if self.inputs.is_focused() {
            self.inputs.move_word_forward();
        }
    }

    fn handle_word_backward(&mut self) {
        if self.is_running() {
            return;
        }
        if self.inputs.is_focused() {
            self.inputs.move_word_backward();
        }
    }

    fn handle_home(&mut self) {
        if self.is_running() {
            return;
        }
        if self.inputs.is_focused() {
            self.inputs.move_home();
        } else if !self.results_view.is_empty() {
            self.results_view.scroll_to_top();
        }
    }

    fn handle_end(&mut self) {
        if self.is_running() {
            return;
        }
        if self.inputs.is_focused() {
            self.inputs.move_end();
        } else if !self.results_view.is_empty() {
            self.results_view.scroll_to_bottom();
        }
    }

    fn handle_top(&mut self) {
        if self.is_running() {
            return;
        }
        self.inputs.blur();
        self.view_selector.focus();
    }

    fn handle_bottom(&mut self) {
        if self.is_running() {
            return;
        }
        self.view_selector.blur();
        self.inputs.blur();
    }

    fn handle_enter(&mut self) {
        if self.is_running() {
            return;
        }
        if self.view_selector.is_focused() {
            if self.view_selector.is_open() {
                if self.view_selector.confirm().is_none() {
                    tracing::warn!("Failed to confirm packet view selector");
                }
                self.current_view = match self.view_selector.selected {
                    0 => PacketView::Capture,
                    1 => PacketView::Send,
                    2 => PacketView::Dump,
                    3 => PacketView::Icmp,
                    4 => PacketView::Traceroute,
                    5 => PacketView::Interfaces,
                    _ => PacketView::Capture,
                };
            } else {
                self.view_selector.open();
            }
        } else if self.inputs.is_focused() {
            self.inputs.blur();
        } else {
            self.execute();
        }
    }

    fn handle_escape(&mut self) {
        if self.is_running() {
            self.stop();
            return;
        }
        if self.view_selector.is_open() {
            self.view_selector.cancel();
            return;
        }
        if self.view_selector.is_focused() {
            self.view_selector.blur();
        }
        self.inputs.blur();
    }

    fn handle_up(&mut self) {
        if self.is_running() {
            return;
        }
        if self.view_selector.is_focused() {
            if self.view_selector.is_open() {
                self.view_selector.move_prev();
            }
        } else if !self.inputs.is_focused() {
            #[cfg(feature = "packet-inspection")]
            if self.has_capture_inspector() && !self.capture_packets.is_empty() {
                self.select_relative_packet(-1);
                return;
            }
            #[cfg(feature = "packet-inspection")]
            if self.capture_focus == CaptureResultsFocus::Decode {
                self.decode_view.scroll_up(1);
            } else {
                self.results_view.scroll_up(1);
            }
            #[cfg(not(feature = "packet-inspection"))]
            self.results_view.scroll_up(1);
        } else {
            self.inputs.focus_prev();
        }
    }

    fn handle_down(&mut self) {
        if self.is_running() {
            return;
        }
        if self.view_selector.is_focused() {
            if self.view_selector.is_open() {
                self.view_selector.move_next();
            }
        } else if !self.inputs.is_focused() {
            #[cfg(feature = "packet-inspection")]
            if self.has_capture_inspector() && !self.capture_packets.is_empty() {
                self.select_relative_packet(1);
                return;
            }
            #[cfg(feature = "packet-inspection")]
            if self.capture_focus == CaptureResultsFocus::Decode {
                self.decode_view.scroll_down(1);
            } else {
                self.results_view.scroll_down(1);
            }
            #[cfg(not(feature = "packet-inspection"))]
            self.results_view.scroll_down(1);
        } else {
            self.inputs.focus_next();
        }
    }

    fn handle_left(&mut self) -> bool {
        if self.is_running() {
            return false;
        }
        if self.view_selector.is_focused() {
            if self.view_selector.is_open() {
                self.view_selector.move_prev();
                true
            } else {
                false
            }
        } else {
            self.inputs.move_left()
        }
    }

    fn handle_right(&mut self) -> bool {
        if self.is_running() {
            return false;
        }
        if self.view_selector.is_focused() {
            if self.view_selector.is_open() {
                self.view_selector.move_next();
                true
            } else {
                false
            }
        } else {
            self.inputs.move_right()
        }
    }

    fn is_input_focused(&self) -> bool {
        self.view_selector.is_focused() || self.inputs.is_focused()
    }

    fn is_at_left_edge(&self) -> bool {
        if self.view_selector.is_focused() {
            if self.view_selector.is_open() {
                self.view_selector.items.is_empty() || self.view_selector.selected == 0
            } else {
                true
            }
        } else if self.inputs.is_focused() {
            self.inputs.is_at_left_edge()
        } else {
            true
        }
    }

    fn is_at_right_edge(&self) -> bool {
        if self.view_selector.is_focused() {
            if self.view_selector.is_open() {
                self.view_selector.items.is_empty()
                    || self.view_selector.selected
                        >= self.view_selector.items.len().saturating_sub(1)
            } else {
                true
            }
        } else if self.inputs.is_focused() {
            self.inputs.is_at_right_edge()
        } else {
            true
        }
    }

    fn page_up(&mut self, page_size: usize) {
        if self.is_running() {
            return;
        }
        self.results_view.page_up(page_size);
    }

    fn page_down(&mut self, page_size: usize) {
        if self.is_running() {
            return;
        }
        self.results_view.page_down(page_size);
    }

    fn primary_target(&self) -> Option<String> {
        Some(self.target().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_tab() -> PacketTab {
        PacketTab::new()
    }

    #[test]
    fn test_enter_in_inputs_focused_blurs_does_not_start() {
        let mut tab = create_test_tab();
        tab.inputs.focus(0);
        assert!(tab.inputs.is_focused());
        tab.handle_enter();
        assert!(!tab.inputs.is_focused());
        assert!(!tab.is_running());
    }

    #[test]
    fn test_enter_in_selector_open_confirms_does_not_start() {
        let mut tab = create_test_tab();
        tab.view_selector.focus();
        tab.view_selector.open();
        assert!(tab.view_selector.is_open());
        tab.handle_enter();
        assert!(!tab.view_selector.is_open());
        assert!(!tab.is_running());
    }

    #[test]
    fn test_interfaces_view_needs_no_privileges() {
        let mut tab = create_test_tab();
        tab.is_root = false;
        tab.current_view = PacketView::Interfaces;
        assert!(!tab.privileges_required());
        assert!(tab.can_run());

        tab.execute();
        assert_ne!(
            tab.state,
            AppState::Error("Root privileges required".to_string())
        );
        assert!(matches!(tab.state, AppState::Completed));
    }

    #[test]
    fn test_privileged_view_blocked_without_root() {
        let mut tab = create_test_tab();
        tab.is_root = false;
        for view in [
            PacketView::Capture,
            PacketView::Send,
            PacketView::Icmp,
            PacketView::Traceroute,
        ] {
            tab.current_view = view;
            assert!(tab.privileges_required());
            assert!(!tab.can_run());
        }
    }

    #[test]
    fn test_privileged_view_allowed_as_root() {
        let mut tab = create_test_tab();
        tab.is_root = true;
        tab.capture_live_ready = true;
        tab.current_view = PacketView::Capture;
        assert!(tab.can_run());
    }

    #[test]
    fn test_capture_allowed_with_bpf_or_cap_without_root() {
        let mut tab = create_test_tab();
        tab.is_root = false;
        tab.capture_live_ready = true;
        tab.current_view = PacketView::Capture;
        assert!(tab.can_run());
    }
}
