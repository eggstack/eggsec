type Network = { channel: number; signal_strength: number };

export function WifiChannelSpectrum(props: { networks: Network[] }) {
  const peaks = new Map<number, { rssi: number; count: number }>();
  for (const n of props.networks) {
    const cur = peaks.get(n.channel);
    if (!cur) peaks.set(n.channel, { rssi: n.signal_strength, count: 1 });
    else peaks.set(n.channel, {
      rssi: Math.max(cur.rssi, n.signal_strength),
      count: cur.count + 1,
    });
  }

  const channels = Array.from({ length: 14 }, (_, i) => i + 1);
  return (
    <div className="visual-block">
      <div className="visual-title">2.4 GHz channel occupancy (peak RSSI)</div>
      <div className="wifi-spectrum">
        {channels.map((ch) => {
          const peak = peaks.get(ch);
          const level = peak
            ? Math.round(((Math.max(-95, Math.min(-30, peak.rssi)) + 95) / 65) * 100)
            : 0;
          return (
            <div key={ch} className="wifi-spectrum-cell" title={peak ? `${peak.count} network(s), ${peak.rssi} dBm` : "idle"}>
              <div className="wifi-spectrum-bar" style={{ height: `${Math.max(4, level)}%` }} />
              <span className="wifi-spectrum-ch">{ch}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}