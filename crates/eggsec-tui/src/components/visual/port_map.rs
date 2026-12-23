use eggsec::scanner::ports::PortStatus;
use ratatui::style::Style;
use ratatui::text::{Line, Span};

use crate::tc;

#[derive(Debug, Clone, Copy)]
pub struct PortMapEntry {
    pub port: u16,
    pub status: PortStatus,
}

fn status_glyph(status: PortStatus) -> (&'static str, ratatui::style::Color) {
    match status {
        PortStatus::Open => ("█", tc!(success)),
        PortStatus::Filtered | PortStatus::OpenFiltered => ("▓", tc!(warning)),
        PortStatus::Closed => ("░", tc!(muted)),
    }
}

/// Compact horizontal port-range map (one row of glyphs + legend).
pub fn port_map_lines(entries: &[PortMapEntry], width: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    lines.push(Line::from(Span::styled(
        "Port range map",
        Style::default().fg(tc!(accent)),
    )));

    if entries.is_empty() {
        lines.push(Line::from(Span::styled(
            "  (no ports to plot)",
            Style::default().fg(tc!(muted)),
        )));
        return lines;
    }

    let min_port = entries.iter().map(|e| e.port).min().unwrap_or(1);
    let max_port = entries.iter().map(|e| e.port).max().unwrap_or(min_port);
    let span = (max_port - min_port).max(1) as usize;
    let bar_w = width.saturating_sub(4) as usize;
    let bar_w = bar_w.max(20);

    let mut glyphs: Vec<(char, ratatui::style::Color)> = vec![('·', tc!(border)); bar_w];

    for entry in entries {
        let pos = if span == 0 {
            0
        } else {
            ((entry.port - min_port) as usize * (bar_w - 1)) / span
        };
        let (g, color) = status_glyph(entry.status);
        glyphs[pos] = (g.chars().next().unwrap_or('█'), color);
    }

    let mut spans: Vec<Span> = Vec::new();
    for (ch, color) in glyphs {
        spans.push(Span::styled(ch.to_string(), Style::default().fg(color)));
    }
    lines.push(Line::from(spans));

    let open_labels: Vec<String> = entries
        .iter()
        .filter(|e| e.status == PortStatus::Open)
        .map(|e| e.port.to_string())
        .collect();
    lines.push(Line::from(vec![
        Span::styled(
            format!("{min_port}…{max_port}  "),
            Style::default().fg(tc!(muted)),
        ),
        Span::styled(
            if open_labels.is_empty() {
                "open: —".to_string()
            } else {
                format!("open: {}", open_labels.join(", "))
            },
            Style::default().fg(tc!(success)),
        ),
    ]));
    lines.push(Line::from(Span::styled(
        "█ open  ▓ filtered  ░ closed  · gap",
        Style::default().fg(tc!(muted)),
    )));

    lines
}

/// Fixed-width cells for a small probed-port set (e.g. LAN 12-port sweep).
pub fn port_sweep_grid_lines(
    probed_ports: &[u16],
    open_ports: &std::collections::HashSet<u16>,
    subtitle: &str,
) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    lines.push(Line::from(Span::styled(
        "LAN port sweep",
        Style::default().fg(tc!(accent)),
    )));
    lines.push(Line::from(Span::styled(
        subtitle.to_string(),
        Style::default().fg(tc!(muted)),
    )));

    if probed_ports.is_empty() {
        lines.push(Line::from(Span::styled(
            "  (no ports configured)",
            Style::default().fg(tc!(muted)),
        )));
        return lines;
    }

    let cell_w = 6usize;
    let mut line_glyphs: Vec<Span> = Vec::new();
    let mut line_ports: Vec<Span> = Vec::new();
    for (i, port) in probed_ports.iter().enumerate() {
        if i > 0 && i % 6 == 0 {
            lines.push(Line::from(line_glyphs));
            lines.push(Line::from(line_ports));
            line_glyphs = Vec::new();
            line_ports = Vec::new();
        }
        let status = if open_ports.contains(port) {
            PortStatus::Open
        } else {
            PortStatus::Closed
        };
        let (g, color) = status_glyph(status);
        let g_str = format!("{:<cell_w$}", g, cell_w = cell_w);
        let p_str = format!("{:<cell_w$}", port, cell_w = cell_w);
        line_glyphs.push(Span::styled(g_str, Style::default().fg(color)));
        line_ports.push(Span::styled(p_str, Style::default().fg(tc!(muted))));
    }
    if !line_glyphs.is_empty() {
        lines.push(Line::from(line_glyphs));
        lines.push(Line::from(line_ports));
    }
    lines.push(Line::from(Span::styled(
        "█ open  ░ closed (not seen open on selected scope)",
        Style::default().fg(tc!(muted)),
    )));
    lines
}
