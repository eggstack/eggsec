use rustc_hash::FxHashMap;

use ratatui::style::Style;
use ratatui::text::{Line, Span};

use crate::tc;

#[cfg(feature = "packet-inspection")]
pub fn protocol_counts_from_packet_infos(
    packets: &[eggsec::packet::PacketInfo],
) -> FxHashMap<String, usize> {
    let mut counts = FxHashMap::default();
    for pkt in packets {
        let name = pkt
            .ip
            .as_ref()
            .map(|ip| ip.protocol_name.clone())
            .unwrap_or_else(|| "L2".to_string());
        *counts.entry(name).or_default() += 1;
    }
    counts
}

pub fn protocol_mix_lines(counts: &FxHashMap<String, usize>, width: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    lines.push(Line::from(Span::styled(
        "Protocol mix",
        Style::default().fg(tc!(accent)),
    )));

    if counts.is_empty() {
        lines.push(Line::from(Span::styled(
            "  (no L3+ packets)",
            Style::default().fg(tc!(muted)),
        )));
        return lines;
    }

    let total: usize = counts.values().sum();
    let bar_w = width.saturating_sub(22) as usize;
    let mut entries: Vec<_> = counts.iter().collect();
    entries.sort_by(|a, b| b.1.cmp(a.1));

    for (proto, count) in entries.iter().take(6) {
        let frac = (**count) as f32 / total as f32;
        let filled = ((frac * bar_w as f32).round() as usize).clamp(0, bar_w);
        let bar: String = (0..bar_w)
            .map(|i| if i < filled { '█' } else { '░' })
            .collect();
        lines.push(Line::from(vec![
            Span::styled(format!("{proto:8} "), Style::default().fg(tc!(success))),
            Span::styled(bar, Style::default().fg(tc!(primary))),
            Span::styled(
                format!(" {:>3} ({:.0}%)", count, frac * 100.0),
                Style::default().fg(tc!(muted)),
            ),
        ]));
    }
    lines
}
