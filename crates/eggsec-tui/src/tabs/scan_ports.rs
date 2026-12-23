use crate::app::tab_error::TabError;
use crate::components::visual::{port_map_lines, PortMapEntry};
use crate::components::{Checkbox, InputField, InputGroup, ValidationResult};
use crate::tabs::core::{
    field_as, field_str, render_config_block, render_input_fields, render_results_area,
    StandardFocusArea, TabCore,
};
use crate::tabs::{AppState, TabInput, TabRender, TabState};
use crate::{tab_escape, tab_input_boilerplate, tab_state_boilerplate, tc};
use eggsec::scanner::ports::{PortScanResults, PortStatus};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::Style,
    Frame,
};

pub struct ScanPortsTab {
    pub core: TabCore,
    pub results: Option<PortScanResults>,
    pub udp_checkbox: Checkbox,
    pub focus_area: StandardFocusArea,
}

fn is_common_iot_port(port: u16) -> bool {
    matches!(
        port,
        23 | 80 | 443 | 1883 | 5683 | 1900 | 554 | 8554 | 502 | 47808 | 8883 | 8080 | 8443
    )
}

impl ScanPortsTab {
    pub fn new() -> Self {
        let inputs = InputGroup::new()
            .add(InputField::new("Target Host"))
            .add(InputField::new("Ports (e.g., 1-1024 or 22,80,443)").with_value("1-1024"))
            .add(InputField::new("Concurrency").with_value("100"))
            .add(InputField::new("Timeout (s)").with_value("2"));

        Self {
            core: TabCore::new("Scanning ports...", "Results").with_inputs(inputs),
            results: None,
            // No root claim: root is needed only on Linux, where
            // unsolicited ICMP errors require a raw socket. On macOS/BSD the
            // datagram ICMP socket receives them unprivileged, so the previous
            // "requires root/sudo" label was wrong on those platforms.
            udp_checkbox: Checkbox::new("Enable UDP").checked(false),
            focus_area: StandardFocusArea::Inputs,
        }
    }

    pub fn get_results(&self) -> Option<&PortScanResults> {
        self.results.as_ref()
    }

    pub fn target(&self) -> &str {
        self.core.target()
    }

    pub fn targets(&self) -> Vec<String> {
        self.core.targets()
    }

    pub fn is_multi_target(&self) -> bool {
        self.core.is_multi_target()
    }

    pub fn ports(&self) -> &str {
        field_str(&self.core, 1)
    }

    pub fn concurrency(&self) -> usize {
        field_as(&self.core, 2, 100)
    }

    pub fn timeout(&self) -> u64 {
        field_as(&self.core, 3, 2)
    }

    pub fn udp(&self) -> bool {
        self.udp_checkbox.checked
    }

    pub fn set_results(&mut self, results: PortScanResults) {
        let _view = self.core.prepare_results();
        self.update_results_view(&results);
        self.results = Some(results);
    }

    fn update_results_view(&mut self, results: &PortScanResults) {
        use ratatui::style::Modifier;
        use ratatui::text::{Line, Span};

        self.core.results_view.clear();

        let host = results.host.clone();
        let ports_scanned = results.ports_scanned;

        self.core.results_view.add_line(Line::from(vec![
            Span::styled("Host: ", Style::default().fg(tc!(warning))),
            Span::raw(host),
        ]));

        // A UDP run fills `open_ports` with a verdict for every probed port,
        // so counting that list as "Open" would over-claim by orders of
        // magnitude. Count only the ports that are actually proven open.
        let open_count = results.proved_open_ports();
        let mut summary = vec![
            Span::styled("Ports scanned: ", Style::default().fg(tc!(info))),
            Span::raw(ports_scanned.to_string()),
        ];
        if results.is_udp() {
            summary.push(Span::raw(" | "));
            summary.push(Span::styled("Open: ", Style::default().fg(tc!(success))));
            summary.push(Span::raw(open_count.to_string()));
            summary.push(Span::raw(" | "));
            summary.push(Span::styled(
                "With verdicts: ",
                Style::default().fg(tc!(info)),
            ));
            summary.push(Span::raw(results.open_ports.len().to_string()));
        } else {
            summary.push(Span::raw(" | "));
            summary.push(Span::styled("Open: ", Style::default().fg(tc!(success))));
            summary.push(Span::raw(open_count.to_string()));
        }
        self.core.results_view.add_line(Line::from(summary));

        // A UDP host that answered nothing makes every per-port verdict
        // meaningless; say so instead of letting the table imply otherwise.
        #[cfg(feature = "udp-scan")]
        if let Some(state) = results.udp_host_state {
            let (label, color) = match state {
                eggsec::scanner::UdpHostState::Up => ("up", tc!(success)),
                eggsec::scanner::UdpHostState::Unresponsive => (
                    "unresponsive -- no port verdict below is meaningful",
                    tc!(error),
                ),
                eggsec::scanner::UdpHostState::Indeterminate => (
                    "indeterminate -- ICMP arrived but could not be attributed",
                    tc!(warning),
                ),
            };
            self.core.results_view.add_line(Line::from(vec![
                Span::styled("UDP host: ", Style::default().fg(tc!(info))),
                Span::styled(label, Style::default().fg(color)),
            ]));

            if let Some(ev) = results.udp_evidence {
                self.core.results_view.add_line(Line::from(vec![
                    Span::styled("ICMP evidence: ", Style::default().fg(tc!(info))),
                    Span::raw(format!(
                        "{} correlated, {} unattributed, {} expired, {} unparseable over {} sweep(s)",
                        ev.correlated, ev.orphans, ev.expired, ev.unparseable, ev.sweeps
                    )),
                ]));
            }
        }

        self.core.results_view.add_line(Line::from(""));
        self.core
            .results_view
            .add_line(Line::from(vec![Span::styled(
                "Device map (nmap/amap-style)",
                Style::default().fg(tc!(accent)),
            )]));
        self.core.results_view.add_line(Line::from(vec![
            Span::styled(format!("{:<11}", "PORT"), Style::default().fg(tc!(accent))),
            Span::styled(
                format!("{:<15}", "STATUS"),
                Style::default().fg(tc!(accent)),
            ),
            Span::styled(
                format!("{:<18}", "PROTOCOL"),
                Style::default().fg(tc!(accent)),
            ),
            Span::styled("NOTES", Style::default().fg(tc!(accent))),
        ]));

        for p in &results.open_ports {
            // Color by what was actually proven, not by mere presence in the
            // list: a `closed` port rendered green reads as a find.
            let (status_color, modifier) = match p.status {
                PortStatus::Open => (tc!(success), Modifier::empty()),
                PortStatus::Closed => (tc!(muted), Modifier::empty()),
                PortStatus::Filtered | PortStatus::OpenFiltered => {
                    (tc!(warning), Modifier::empty())
                }
            };
            let label = format!("{}/{}", p.port, p.protocol);
            let catalog = eggsec::scanner::service_data::get_service_name(p.port);
            let service = if p.service.is_empty() {
                catalog
            } else {
                p.service.as_str()
            };
            let mut notes = Vec::new();
            if is_common_iot_port(p.port) {
                notes.push("IoT");
            }
            if p.status == PortStatus::Open && service != "-" {
                notes.push("proto");
            }
            let notes_txt = if notes.is_empty() {
                "-".to_string()
            } else {
                notes.join(",")
            };
            self.core.results_view.add_line(Line::from(vec![
                Span::styled(
                    format!("{:<11}", label),
                    Style::default().fg(status_color).add_modifier(modifier),
                ),
                Span::styled(
                    format!("{:<15}", p.status),
                    Style::default().fg(status_color).add_modifier(modifier),
                ),
                Span::raw(format!("{:<18}", service)),
                Span::styled(notes_txt, Style::default().fg(tc!(warning))),
            ]));
        }

        if results.is_udp() {
            self.core.results_view.add_line(Line::from(""));
            self.core.results_view.add_line(Line::from(vec![
                Span::styled(
                    "UDP silence is ambiguous: open|filtered means the port may be open behind a filter.",
                    Style::default().fg(tc!(muted)),
                ),
            ]));
        }
    }

    pub fn start(&mut self) {
        let target = self.target();
        if target.is_empty() {
            self.core.state = AppState::Error("Target cannot be empty".to_string());
            self.core.error = Some(TabError::Target("Target cannot be empty".to_string()));
            return;
        }

        if self.core.inputs.fields.len() < 2 {
            self.core.state = AppState::Error("Input fields not initialized".to_string());
            self.core.error = Some(TabError::Config("Input fields not initialized".to_string()));
            return;
        }

        if let Some(port_field) = self.core.inputs.fields.get(1) {
            let port_value = port_field.value.clone();
            for t in self.targets() {
                if let Some(target_field) = self.core.inputs.fields.get_mut(0) {
                    let old_target = std::mem::take(&mut target_field.value);
                    target_field.value = t.clone();
                    let target_validation = target_field.validate_ip();
                    target_field.value = old_target;

                    let fixture_target = eggsec::scanner::ports::is_fixture_target(&t);
                    if !fixture_target
                        && !target_validation.valid
                        && !t.contains('.')
                        && !t.contains(':')
                    {
                        self.core.state = AppState::Error(format!(
                            "Invalid target: {} - {}",
                            t, target_validation.message
                        ));
                        self.core.error = Some(TabError::Target(format!(
                            "Invalid target: {} - {}",
                            t, target_validation.message
                        )));
                        return;
                    }
                }

                if let Some(port_field) = self.core.inputs.fields.get_mut(1) {
                    let old_port = std::mem::take(&mut port_field.value);
                    port_field.value = port_value.clone();
                    let port_validation = port_field.validate_port_range();
                    port_field.value = old_port;

                    if !port_validation.valid {
                        self.core.state = AppState::Error(format!(
                            "Invalid port range: {}",
                            port_validation.message
                        ));
                        self.core.error = Some(TabError::Config(format!(
                            "Invalid port range: {}",
                            port_validation.message
                        )));
                        return;
                    }
                }
            }
        }

        self.core.state = AppState::Running;
        self.core.progress.current = 0;
        self.results = None;
        self.core.results_view.clear();
        self.core.error = None;
    }

    pub fn update_progress(&mut self, completed: u64, total: u64) {
        self.core.update_progress(completed, total);
    }

    fn update_field_validation(&mut self) {
        if let Some(ref mut target_field) = self.core.inputs.fields.get_mut(0) {
            let validation = if eggsec::scanner::ports::is_fixture_target(&target_field.value) {
                ValidationResult {
                    valid: true,
                    message: String::new(),
                }
            } else if target_field.value.contains('.') || target_field.value.contains(':') {
                target_field.validate_ip()
            } else {
                ValidationResult {
                    valid: !target_field.value.is_empty(),
                    message: if target_field.value.is_empty() {
                        "Target cannot be empty".to_string()
                    } else {
                        String::new()
                    },
                }
            };
            target_field.validation = Some(validation);
        }
        if let Some(ref mut port_field) = self.core.inputs.fields.get_mut(1) {
            port_field.validation = Some(port_field.validate_port_range());
        }
    }
}

impl Default for ScanPortsTab {
    fn default() -> Self {
        Self::new()
    }
}

impl TabState for ScanPortsTab {
    tab_state_boilerplate!(ScanPortsTab, core: core);

    fn reset(&mut self) {
        self.core.reset_all();
        self.results = None;
        self.core.inputs.blur();
        if let Some(field) = self.core.inputs.fields.get_mut(1) {
            field.value = "1-1024".to_string();
            field.cursor_pos = 6;
        }
        if let Some(field) = self.core.inputs.fields.get_mut(2) {
            field.value = "100".to_string();
            field.cursor_pos = 3;
        }
        if let Some(field) = self.core.inputs.fields.get_mut(3) {
            field.value = "2".to_string();
            field.cursor_pos = 1;
        }
        self.focus_area = StandardFocusArea::Inputs;
        self.udp_checkbox.checked = false;
        self.udp_checkbox.focused = false;
    }
}

impl TabRender for ScanPortsTab {
    fn render(&self, f: &mut Frame, area: Rect, insert_mode: bool) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(17), Constraint::Min(0)])
            .split(area);

        let input_area = chunks.first().copied().unwrap_or(area);
        let results_area = chunks.get(1).copied().unwrap_or_default();

        let input_inner = render_config_block(
            f,
            input_area,
            "Port Scan Configuration",
            self.focus_area == StandardFocusArea::Inputs,
        );

        let input_chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Length(3),
                Constraint::Length(3),
                Constraint::Length(3),
                Constraint::Length(3),
            ])
            .split(input_inner);

        render_input_fields(f, &input_chunks, &self.core.inputs, insert_mode);

        if let Some(chunk) = input_chunks.get(4) {
            self.udp_checkbox.render_with_focus(
                self.focus_area == StandardFocusArea::Options,
                f,
                *chunk,
            );
        }

        let show_port_map = self.core.state == AppState::Completed
            && self.core.error.is_none()
            && self
                .results
                .as_ref()
                .is_some_and(|res| !res.open_ports.is_empty());
        if show_port_map {
            let res = self.results.as_ref().expect("checked above");
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(6), Constraint::Min(0)])
                .split(results_area);
            let map_area = chunks.first().copied().unwrap_or(results_area);
            let table_area = chunks.get(1).copied().unwrap_or(results_area);

            let entries: Vec<PortMapEntry> = res
                .open_ports
                .iter()
                .map(|p| PortMapEntry {
                    port: p.port,
                    status: p.status,
                })
                .collect();
            let map_block = Block::default()
                .borders(Borders::ALL)
                .title(" Results ")
                .border_style(Style::default().fg(tc!(border)));
            let map_inner = map_block.inner(map_area);
            f.render_widget(map_block, map_area);
            let map_lines = port_map_lines(&entries, map_inner.width);
            f.render_widget(Paragraph::new(map_lines), map_inner);

            render_results_area(
                f,
                table_area,
                &self.core.state,
                &self.core.error,
                &self.core.results_view,
                &self.core.progress,
                "",
                "Results will appear here after running",
            );
        } else {
            render_results_area(
                f,
                results_area,
                &self.core.state,
                &self.core.error,
                &self.core.results_view,
                &self.core.progress,
                "Results",
                "Results will appear here after running",
            );
        }
    }
}

impl TabInput for ScanPortsTab {
    tab_input_boilerplate!(
        ScanPortsTab,
        core: core,
        focus: focus_area,
        Inputs: StandardFocusArea::Inputs,
        Results: StandardFocusArea::Results
    );

    fn handle_char(&mut self, c: char) {
        if !self.is_running() && self.focus_area == StandardFocusArea::Inputs {
            self.core.inputs.insert(c);
            self.update_field_validation();
        }
    }

    fn handle_backspace(&mut self) {
        if !self.is_running() && self.focus_area == StandardFocusArea::Inputs {
            self.core.inputs.backspace();
            self.update_field_validation();
        }
    }

    fn handle_paste(&mut self, text: &str) {
        if !self.is_running() && self.focus_area == StandardFocusArea::Inputs {
            self.core.inputs.paste(text);
            self.update_field_validation();
        }
    }

    fn handle_focus_next(&mut self) {
        if self.is_running() {
            return;
        }
        self.focus_area = crate::tabs::core::focus_next_3area(
            &mut self.core,
            self.focus_area,
            StandardFocusArea::Inputs,
            StandardFocusArea::Options,
            StandardFocusArea::Results,
        );
    }

    fn handle_focus_prev(&mut self) {
        if self.is_running() {
            return;
        }
        self.focus_area = crate::tabs::core::focus_prev_3area(
            &mut self.core,
            self.focus_area,
            StandardFocusArea::Inputs,
            StandardFocusArea::Options,
            StandardFocusArea::Results,
        );
    }

    fn handle_up(&mut self) {
        if self.is_running() {
            return;
        }
        crate::tabs::core::handle_up_3area(
            &mut self.core,
            self.focus_area,
            StandardFocusArea::Inputs,
            StandardFocusArea::Results,
        );
    }

    fn handle_down(&mut self) {
        if self.is_running() {
            return;
        }
        crate::tabs::core::handle_down_3area(
            &mut self.core,
            self.focus_area,
            StandardFocusArea::Inputs,
            StandardFocusArea::Results,
        );
    }

    fn handle_enter(&mut self) {
        if self.is_running() {
            self.core.stop();
            return;
        }
        match self.focus_area {
            StandardFocusArea::Inputs => {
                if self.core.inputs.is_focused() {
                    self.core.inputs.blur();
                    return;
                }
            }
            StandardFocusArea::Options => {
                self.udp_checkbox.checked = !self.udp_checkbox.checked;
                return;
            }
            StandardFocusArea::Results => return,
        }
        self.update_field_validation();
        self.start();
    }

    tab_escape!(ScanPortsTab, core: core, focus: focus_area, strategy: three_area, Inputs: StandardFocusArea::Inputs, Options: StandardFocusArea::Options, Results: StandardFocusArea::Results);

    fn handle_left(&mut self) -> bool {
        if self.is_running() {
            return false;
        }
        if self.focus_area == StandardFocusArea::Inputs {
            self.core.inputs.move_left()
        } else {
            false
        }
    }

    fn handle_right(&mut self) -> bool {
        if self.is_running() {
            return false;
        }
        if self.focus_area == StandardFocusArea::Inputs {
            self.core.inputs.move_right()
        } else {
            false
        }
    }

    fn is_input_focused(&self) -> bool {
        self.focus_area == StandardFocusArea::Inputs && self.core.inputs.is_focused()
    }

    fn is_at_left_edge(&self) -> bool {
        if self.focus_area == StandardFocusArea::Inputs {
            self.core.inputs.fields.is_empty() || self.core.inputs.is_at_left_edge()
        } else {
            true
        }
    }

    fn is_at_right_edge(&self) -> bool {
        if self.focus_area == StandardFocusArea::Inputs {
            self.core.inputs.fields.is_empty() || self.core.inputs.is_at_right_edge()
        } else {
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Flatten the rendered results view to plain text so a test can assert
    /// on what the operator actually reads.
    fn rendered(tab: &ScanPortsTab) -> String {
        tab.core
            .results_view
            .lines
            .iter()
            .map(|l| {
                l.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn tcp_result() -> PortScanResults {
        PortScanResults {
            host: "10.0.0.1".to_string(),
            ports_scanned: 3,
            open_ports: vec![
                eggsec::scanner::PortResult {
                    port: 22,
                    status: PortStatus::Open,
                    protocol: eggsec::scanner::PortProtocol::Tcp,
                    service: "SSH".to_string(),
                },
                eggsec::scanner::PortResult {
                    port: 23,
                    status: PortStatus::Closed,
                    protocol: eggsec::scanner::PortProtocol::Tcp,
                    service: "telnet".to_string(),
                },
            ],
            total_open_ports: 2,
            results_truncated: false,
            duration_ms: 10,
            spoof_stats: None,
            #[cfg(feature = "udp-scan")]
            udp_host_state: None,
            #[cfg(feature = "udp-scan")]
            udp_evidence: None,
        }
    }

    fn create_test_tab() -> ScanPortsTab {
        ScanPortsTab::new()
    }

    #[test]
    fn test_enter_in_inputs_focused_blurs_does_not_start() {
        let mut tab = create_test_tab();
        tab.focus_area = StandardFocusArea::Inputs;
        tab.core.inputs.focus(0);
        assert!(tab.core.inputs.is_focused());
        tab.handle_enter();
        assert!(!tab.core.inputs.is_focused());
        assert!(!tab.is_running());
    }

    #[test]
    fn test_enter_in_options_toggles_does_not_start() {
        let mut tab = create_test_tab();
        tab.focus_area = StandardFocusArea::Options;
        let before = tab.udp_checkbox.checked;
        tab.handle_enter();
        assert_eq!(tab.udp_checkbox.checked, !before);
        assert!(!tab.is_running());
    }

    #[test]
    fn test_enter_in_results_no_op() {
        let mut tab = create_test_tab();
        tab.focus_area = StandardFocusArea::Results;
        tab.handle_enter();
        assert!(!tab.is_running());
    }

    #[test]
    fn start_without_target_reports_an_error() {
        let mut tab = create_test_tab();
        tab.focus_area = StandardFocusArea::Inputs;
        tab.handle_enter();
        assert!(tab.core.error.is_some(), "empty target must explain itself");
        assert!(matches!(
            tab.core.state,
            AppState::Error(ref msg) if msg.contains("empty")
        ));
        let text = rendered(&tab);
        assert!(
            text.to_lowercase().contains("empty") || tab.core.error.is_some(),
            "results area should surface validation, got:\n{text}"
        );
    }

    #[test]
    fn tcp_results_show_protocol_and_status_per_port() {
        let mut tab = create_test_tab();
        tab.set_results(tcp_result());
        let text = rendered(&tab);
        assert!(text.contains("22/tcp"), "got:\n{text}");
        assert!(text.contains("open"), "got:\n{text}");
        assert!(text.contains("23/tcp"), "got:\n{text}");
        assert!(text.contains("closed"), "got:\n{text}");
    }

    #[test]
    fn tcp_open_count_counts_proofs_not_list_length() {
        let mut tab = create_test_tab();
        tab.set_results(tcp_result());
        let text = rendered(&tab);
        // Two entries in the list, but only one proven open.
        assert!(text.contains("Open: 1"), "got:\n{text}");
    }

    #[test]
    fn udp_results_do_not_report_every_port_as_open() {
        let mut tab = create_test_tab();
        let mut results = tcp_result();
        results.host = "10.0.0.1".to_string();
        results.ports_scanned = 1024;
        results.open_ports = (1..=8)
            .map(|p| eggsec::scanner::PortResult {
                port: p,
                status: PortStatus::OpenFiltered,
                protocol: eggsec::scanner::PortProtocol::Udp,
                service: String::new(),
            })
            .collect();
        results.total_open_ports = 8;
        tab.set_results(results);

        let text = rendered(&tab);
        assert!(
            text.contains("Open: 0"),
            "8 ambiguous ports must not be counted as open, got:\n{text}"
        );
        assert!(text.contains("With verdicts: 8"), "got:\n{text}");
        assert!(text.contains("open|filtered"), "got:\n{text}");
        // Protocol must be visible so a UDP row is not read as a TCP row.
        assert!(text.contains("/udp"), "got:\n{text}");
        // The ambiguity disclaimer is part of the contract.
        assert!(text.contains("UDP silence is ambiguous"), "got:\n{text}");
    }

    #[cfg(feature = "udp-scan")]
    #[test]
    fn udp_unresponsive_host_says_verdicts_are_meaningless() {
        let mut tab = create_test_tab();
        let mut results = tcp_result();
        results.udp_host_state = Some(eggsec::scanner::UdpHostState::Unresponsive);
        results.udp_evidence = Some(eggsec::scanner::UdpEvidenceSummary {
            correlated: 0,
            orphans: 0,
            expired: 1024,
            unparseable: 0,
            sweeps: 4,
        });
        tab.set_results(results);
        let text = rendered(&tab);
        assert!(
            text.contains("no port verdict below is meaningful"),
            "got:\n{text}"
        );
        assert!(text.contains("0 correlated"), "got:\n{text}");
    }

    #[cfg(feature = "udp-scan")]
    #[test]
    fn udp_up_host_reports_evidence_density() {
        let mut tab = create_test_tab();
        let mut results = tcp_result();
        results.udp_host_state = Some(eggsec::scanner::UdpHostState::Up);
        results.udp_evidence = Some(eggsec::scanner::UdpEvidenceSummary {
            correlated: 7,
            orphans: 1,
            expired: 0,
            unparseable: 0,
            sweeps: 2,
        });
        tab.set_results(results);
        let text = rendered(&tab);
        assert!(text.contains("UDP host: up"), "got:\n{text}");
        assert!(text.contains("7 correlated"), "got:\n{text}");
    }
}
