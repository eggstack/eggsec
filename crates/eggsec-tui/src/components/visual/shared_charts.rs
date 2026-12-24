//! Theme-aware bar charts reused across assessment result tabs.

use rustc_hash::FxHashMap;

use ratatui::style::Style;
use ratatui::text::{Line, Span};

use crate::tc;

#[derive(Debug, Clone, Copy)]
pub struct LabeledMs {
    pub label: &'static str,
    pub ms: f64,
}

/// Horizontal bars comparing latency percentiles (min/p50/p99/max, etc.).
pub fn latency_percentile_lines(
    title: &str,
    points: &[LabeledMs],
    width: u16,
) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    lines.push(Line::from(Span::styled(
        title.to_string(),
        Style::default().fg(tc!(accent)),
    )));

    if points.is_empty() {
        lines.push(Line::from(Span::styled(
            "  (no latency data)",
            Style::default().fg(tc!(muted)),
        )));
        return lines;
    }

    let max_ms = points.iter().map(|p| p.ms).fold(0.0_f64, f64::max).max(1.0);
    let bar_w = width.saturating_sub(20) as usize;

    for p in points {
        let frac = (p.ms / max_ms).clamp(0.0, 1.0);
        let filled = ((frac * bar_w as f64).round() as usize).min(bar_w);
        let bar: String = (0..bar_w)
            .map(|i| if i < filled { '█' } else { '░' })
            .collect();
        lines.push(Line::from(vec![
            Span::styled(
                format!("{:<4} ", p.label),
                Style::default().fg(tc!(success)),
            ),
            Span::styled(bar, Style::default().fg(tc!(primary))),
            Span::styled(format!(" {:>7.1}ms", p.ms), Style::default().fg(tc!(muted))),
        ]));
    }
    lines
}

/// Counts keyed by severity label (critical, high, medium, …).
pub fn severity_mix_lines(
    title: &str,
    counts: &FxHashMap<String, usize>,
    width: u16,
) -> Vec<Line<'static>> {
    let mut as_counts: FxHashMap<String, usize> = FxHashMap::default();
    for (k, v) in counts {
        as_counts.insert(k.clone(), *v);
    }
    labeled_mix_lines(title, &as_counts, width)
}

/// Generic labeled horizontal bars (status codes, OWASP categories, protocols).
pub fn labeled_mix_lines(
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
            "  (none)",
            Style::default().fg(tc!(muted)),
        )));
        return lines;
    }

    let total: usize = counts.values().copied().sum::<usize>().max(1);
    let bar_w = width.saturating_sub(22) as usize;
    let mut entries: Vec<_> = counts.iter().collect();
    entries.sort_by(|a, b| b.1.cmp(a.1));

    for (label, count) in entries.iter().take(8) {
        let frac = (**count) as f32 / total as f32;
        let filled = ((frac * bar_w as f32).round() as usize).clamp(0, bar_w);
        let bar: String = (0..bar_w)
            .map(|i| if i < filled { '█' } else { '░' })
            .collect();
        lines.push(Line::from(vec![
            Span::styled(format!("{label:10} "), Style::default().fg(tc!(success))),
            Span::styled(bar, Style::default().fg(tc!(primary))),
            Span::styled(
                format!(" {:>3} ({:.0}%)", count, frac * 100.0),
                Style::default().fg(tc!(muted)),
            ),
        ]));
    }
    lines
}

/// Single-row compliance-style score gauge (0–100%).
pub fn score_gauge_lines(label: &str, percent: f32, width: u16) -> Vec<Line<'static>> {
    let pct = percent.clamp(0.0, 100.0);
    let bar_w = width.saturating_sub(label.len() as u16 + 12) as usize;
    let filled = ((pct / 100.0) * bar_w as f32).round() as usize;
    let bar: String = (0..bar_w)
        .map(|i| if i < filled { '█' } else { '░' })
        .collect();
    let color = if pct >= 80.0 {
        tc!(success)
    } else if pct >= 50.0 {
        tc!(warning)
    } else {
        tc!(error)
    };
    vec![Line::from(vec![
        Span::styled(format!("{label}: "), Style::default().fg(tc!(accent))),
        Span::styled(bar, Style::default().fg(color)),
        Span::styled(format!(" {:.1}%", pct), Style::default().fg(tc!(muted))),
    ])]
}

/// WAF confidence 0–100.
pub fn confidence_gauge_lines(confidence: u8, width: u16) -> Vec<Line<'static>> {
    score_gauge_lines("Confidence", confidence as f32, width)
}
