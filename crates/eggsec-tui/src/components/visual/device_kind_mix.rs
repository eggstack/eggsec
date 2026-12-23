use rustc_hash::FxHashMap;

use ratatui::style::Style;
use ratatui::text::{Line, Span};

use crate::tc;

pub fn device_kind_counts(devices: &[eggsec::wireless::LanDevice]) -> FxHashMap<String, usize> {
    let mut counts = FxHashMap::default();
    for d in devices {
        *counts
            .entry(d.device_kind.as_str().to_string())
            .or_default() += 1;
    }
    counts
}

pub fn device_kind_mix_lines(
    title: &str,
    counts: &FxHashMap<String, usize>,
    width: u16,
) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    lines.push(Line::from(Span::styled(
        title.to_string(),
        Style::default().fg(tc!(accent)),
    )));

    if counts.is_empty() {
        lines.push(Line::from(Span::styled(
            "  (no devices)",
            Style::default().fg(tc!(muted)),
        )));
        return lines;
    }

    let total: usize = counts.values().sum();
    let bar_w = width.saturating_sub(22) as usize;
    let mut entries: Vec<_> = counts.iter().collect();
    entries.sort_by(|a, b| b.1.cmp(a.1));

    for (kind, count) in entries.iter().take(8) {
        let frac = (**count) as f32 / total as f32;
        let filled = ((frac * bar_w as f32).round() as usize).clamp(0, bar_w);
        let bar: String = (0..bar_w)
            .map(|i| if i < filled { '█' } else { '░' })
            .collect();
        lines.push(Line::from(vec![
            Span::styled(format!("{kind:8} "), Style::default().fg(tc!(success))),
            Span::styled(bar, Style::default().fg(tc!(primary))),
            Span::styled(
                format!(" {:>3} ({:.0}%)", count, frac * 100.0),
                Style::default().fg(tc!(muted)),
            ),
        ]));
    }
    lines
}
