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

pub fn wifi_channel_spectrum_lines(points: &[WifiChannelPoint], width: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    lines.push(Line::from(Span::styled(
        "2.4 GHz channel occupancy (peak RSSI)",
        Style::default().fg(tc!(accent)),
    )));

    if points.is_empty() {
        lines.push(Line::from(Span::styled(
            "  (no networks)",
            Style::default().fg(tc!(muted)),
        )));
        return lines;
    }

    let w = width.saturating_sub(4) as usize;
    let slot_w = (w / 14).max(3);

    let mut header = String::new();
    for ch in 1..=14u8 {
        header.push_str(&format!("{ch:slot_w$}"));
    }
    lines.push(Line::from(Span::styled(
        header,
        Style::default().fg(tc!(muted)),
    )));

    let mut bar = String::new();
    for ch in 1..=14u8 {
        let level = points
            .iter()
            .find(|p| p.channel == ch)
            .map(|p| super::rssi_bars::rssi_to_bar_level(p.peak_rssi))
            .unwrap_or(0);
        let ch = super::rssi_bars::rssi_bar_char(level);
        bar.push_str(&format!("{ch:slot_w$}"));
    }
    lines.push(Line::from(Span::styled(
        bar,
        Style::default().fg(tc!(primary)),
    )));

    let legend: String = points
        .iter()
        .map(|p| format!("ch{}:{}", p.channel, p.networks))
        .collect::<Vec<_>>()
        .join(" · ");
    lines.push(Line::from(Span::styled(
        legend,
        Style::default().fg(tc!(info)),
    )));

    lines
}
