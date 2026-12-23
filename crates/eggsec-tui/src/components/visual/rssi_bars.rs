use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};

use crate::tc;

/// One row in an RSSI bar chart (address or label + optional dBm).
#[derive(Debug, Clone)]
pub struct RssiBarItem<'a> {
    pub label: &'a str,
    pub rssi_dbm: Option<i32>,
}

/// Map RSSI (dBm) to a 0..=8 bar height index.
pub fn rssi_to_bar_level(rssi: i32) -> usize {
    // Typical lab range: -95 (weak) .. -30 (strong)
    let clamped = rssi.clamp(-95, -30);
    let normalized = (clamped + 95) as f32 / 65.0;
    ((normalized * 8.0).round() as usize).min(8)
}

const BAR_BLOCKS: [char; 9] = [' ', '▏', '▎', '▍', '▌', '▋', '▊', '▉', '█'];

pub fn rssi_bar_char(level: usize) -> char {
    BAR_BLOCKS[level.min(8)]
}

/// Horizontal RSSI bars for BLE / Wi‑Fi device lists.
pub fn rssi_bar_lines<'a>(
    title: &'a str,
    items: &[RssiBarItem<'a>],
    selected: Option<usize>,
    max_rows: usize,
) -> Vec<Line<'a>> {
    let mut lines = Vec::new();
    lines.push(Line::from(Span::styled(
        title,
        Style::default().fg(tc!(accent)),
    )));
    if items.is_empty() {
        lines.push(Line::from(Span::styled(
            "  (no signal data)",
            Style::default().fg(tc!(muted)),
        )));
        return lines;
    }

    let label_w = items
        .iter()
        .take(max_rows)
        .map(|i| i.label.chars().count())
        .max()
        .unwrap_or(8)
        .clamp(8, 18);

    for (idx, item) in items.iter().take(max_rows).enumerate() {
        let is_sel = selected == Some(idx);
        let base = if is_sel {
            Style::default()
                .fg(tc!(selected_text))
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(tc!(success))
        };
        let bar_style = if is_sel {
            Style::default().fg(tc!(primary))
        } else {
            Style::default().fg(tc!(info))
        };

        let (bar, rssi_txt) = match item.rssi_dbm {
            Some(rssi) => {
                let level = rssi_to_bar_level(rssi);
                let ch = rssi_bar_char(level);
                let bar_str: String = (0..8).map(|i| if i < level { ch } else { '▁' }).collect();
                (bar_str, format!("{rssi} dBm"))
            }
            None => ("────────".to_string(), "n/a".to_string()),
        };

        let mut label = item.label.to_string();
        if label.chars().count() > label_w {
            label = label.chars().take(label_w.saturating_sub(1)).collect();
            label.push('…');
        }

        lines.push(Line::from(vec![
            Span::styled(format!("{label:label_w$} "), base),
            Span::styled(bar, bar_style),
            Span::styled(format!(" {rssi_txt}"), Style::default().fg(tc!(muted))),
        ]));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stronger_signal_gets_taller_bar() {
        assert!(rssi_to_bar_level(-40) > rssi_to_bar_level(-85));
    }
}
