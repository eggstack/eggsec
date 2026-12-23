use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};

use crate::tc;

/// One row in an RSSI bar chart (address or label + optional dBm).
#[derive(Debug, Clone)]
pub struct RssiBarItem<'a> {
    pub label: &'a str,
    pub rssi_dbm: Option<i32>,
}

/// Map RSSI (dBm) to a 0..=8 bar height index (absolute scale).
pub fn rssi_to_bar_level(rssi: i32) -> usize {
    let clamped = rssi.clamp(-95, -30);
    let normalized = (clamped + 95) as f32 / 65.0;
    ((normalized * 8.0).round() as usize).min(8)
}

const BAR_WIDTH: usize = 18;

/// Relative strength within one scan so weak vs strong devices are obvious.
fn relative_bar_width(rssi: i32, min: i32, max: i32) -> usize {
    if max <= min {
        return BAR_WIDTH;
    }
    let t = (rssi - min) as f32 / (max - min) as f32;
    (t * BAR_WIDTH as f32).round().clamp(1.0, BAR_WIDTH as f32) as usize
}

const BAR_BLOCKS: [char; 9] = [' ', '▏', '▎', '▍', '▌', '▋', '▊', '▉', '█'];

pub fn rssi_bar_char(level: usize) -> char {
    BAR_BLOCKS[level.min(8)]
}

/// Horizontal RSSI bars for BLE / Wi‑Fi device lists (relative width per scan).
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

    let rssi_values: Vec<i32> = items.iter().filter_map(|i| i.rssi_dbm).collect();
    let (min_rssi, max_rssi) = if rssi_values.is_empty() {
        (-95, -30)
    } else {
        (
            *rssi_values.iter().min().unwrap_or(&-95),
            *rssi_values.iter().max().unwrap_or(&-30),
        )
    };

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
                let filled = relative_bar_width(rssi, min_rssi, max_rssi);
                let bar_str: String = (0..BAR_WIDTH)
                    .map(|i| if i < filled { '█' } else { '░' })
                    .collect();
                (bar_str, format!("{rssi} dBm"))
            }
            None => ("░".repeat(BAR_WIDTH), "n/a".to_string()),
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

    if rssi_values.len() > 1 {
        lines.push(Line::from(Span::styled(
            format!("  (bars scaled {min_rssi}…{max_rssi} dBm in this scan)",),
            Style::default().fg(tc!(muted)),
        )));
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

    #[test]
    fn relative_width_orders_devices() {
        assert!(relative_bar_width(-50, -80, -50) > relative_bar_width(-80, -80, -50));
    }
}
