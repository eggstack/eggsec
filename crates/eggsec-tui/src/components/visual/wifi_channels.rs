use ratatui::style::Style;
use ratatui::text::{Line, Span};

use crate::tc;

#[derive(Debug, Clone, Copy)]
pub struct WifiChannelPoint {
    pub channel: u8,
    /// Strongest RSSI seen on this channel (dBm).
    pub peak_rssi: i32,
    pub networks: u8,
}

/// Build per-channel peaks for 2.4 GHz channels 1–14 (extend with 36+ for 5 GHz labels).
pub fn aggregate_wifi_channels(networks: &[(u8, i32)]) -> Vec<WifiChannelPoint> {
    let mut buckets: [Option<(i32, u8)>; 15] = [None; 15];
    for &(ch, rssi) in networks {
        let idx = ch as usize;
        if idx >= buckets.len() {
            continue;
        }
        match buckets[idx] {
            Some((peak, count)) => {
                buckets[idx] = Some((peak.max(rssi), count.saturating_add(1)));
            }
            None => buckets[idx] = Some((rssi, 1)),
        }
    }
    (1..=14u8)
        .filter_map(|ch| {
            let (peak, count) = buckets[ch as usize]?;
            Some(WifiChannelPoint {
                channel: ch,
                peak_rssi: peak,
                networks: count,
            })
        })
        .collect()
}

const CHART_ROWS: usize = 5;

fn channel_bar_heights(points: &[WifiChannelPoint]) -> [usize; 15] {
    let mut heights = [0usize; 15];
    if points.is_empty() {
        return heights;
    }
    let mut min_rssi = i32::MAX;
    let mut max_rssi = i32::MIN;
    for p in points {
        min_rssi = min_rssi.min(p.peak_rssi);
        max_rssi = max_rssi.max(p.peak_rssi);
        heights[p.channel as usize] = 1;
    }
    for ch in 1..=14u8 {
        let Some(p) = points.iter().find(|p| p.channel == ch) else {
            continue;
        };
        heights[ch as usize] = if max_rssi <= min_rssi {
            CHART_ROWS
        } else {
            let t = (p.peak_rssi - min_rssi) as f32 / (max_rssi - min_rssi) as f32;
            let scaled = (t * CHART_ROWS as f32).round() as usize;
            scaled.clamp(1, CHART_ROWS)
        };
    }
    heights
}

/// Vertical block chart: channel labels, readable █ columns, peak RSSI legend.
pub fn wifi_channel_spectrum_lines(points: &[WifiChannelPoint], width: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    lines.push(Line::from(Span::styled(
        "2.4 GHz channel occupancy (peak RSSI, relative bar height)",
        Style::default().fg(tc!(accent)),
    )));

    let col_w = ((width.saturating_sub(4) as usize) / 14).clamp(2, 4);
    let heights = channel_bar_heights(points);

    if points.is_empty() {
        lines.push(Line::from(Span::styled(
            "  (no networks)",
            Style::default().fg(tc!(muted)),
        )));
        return lines;
    }

    for row in 0..CHART_ROWS {
        let mut spans: Vec<Span<'static>> = Vec::new();
        for ch in 1..=14u8 {
            let h = heights[ch as usize];
            let row_from_bottom = CHART_ROWS - 1 - row;
            let filled = h > 0 && row_from_bottom < h;
            let glyph = if filled { "█" } else { "·" };
            let cell: String = (0..col_w).map(|_| glyph).collect();
            let style = if filled {
                Style::default().fg(tc!(primary))
            } else {
                Style::default().fg(tc!(muted))
            };
            spans.push(Span::styled(cell, style));
        }
        lines.push(Line::from(spans));
    }

    let mut labels = String::new();
    for ch in 1..=14u8 {
        labels.push_str(&format!("{:>col_w$}", ch));
    }
    lines.push(Line::from(Span::styled(
        labels,
        Style::default().fg(tc!(info)),
    )));

    let mut sorted = points.to_vec();
    sorted.sort_by_key(|p| p.channel);
    let legend = sorted
        .iter()
        .map(|p| format!("ch{} {}dBm×{}", p.channel, p.peak_rssi, p.networks))
        .collect::<Vec<_>>()
        .join("  ");
    lines.push(Line::from(Span::styled(
        legend,
        Style::default().fg(tc!(success)),
    )));

    lines
}
