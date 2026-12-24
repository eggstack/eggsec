//! Small theme-aware charts for scan/capture results (no third-party chart deps).

mod port_map;
mod shared_charts;

#[cfg(feature = "wireless")]
mod device_kind_mix;
#[cfg(feature = "packet-inspection")]
mod protocol_mix;
#[cfg(feature = "wireless")]
mod rssi_bars;
#[cfg(feature = "wireless")]
mod wifi_channels;

pub use port_map::{port_map_lines, port_sweep_grid_lines, PortMapEntry};
pub use shared_charts::{
    confidence_gauge_lines, labeled_mix_lines, latency_percentile_lines, score_gauge_lines,
    severity_mix_lines, LabeledMs,
};

#[cfg(feature = "packet-inspection")]
pub use protocol_mix::{protocol_counts_from_packet_infos, protocol_mix_lines};

#[cfg(feature = "wireless")]
pub use device_kind_mix::{device_kind_counts, device_kind_mix_lines};
#[cfg(feature = "wireless")]
pub use rssi_bars::{rssi_bar_lines, RssiBarItem};
#[cfg(feature = "wireless")]
pub use wifi_channels::{aggregate_wifi_channels, wifi_channel_spectrum_lines, WifiChannelPoint};
