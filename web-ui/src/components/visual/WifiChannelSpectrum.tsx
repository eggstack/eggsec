type Network = { channel: number; signal_strength: number };

const CHART_PX = 72;

function relativeHeight(rssi: number, min: number, max: number): number {
  if (max <= min) return CHART_PX;
  const t = (rssi - min) / (max - min);
  return Math.max(12, Math.round(t * CHART_PX));
}

export function WifiChannelSpectrum(props: { networks: Network[] }) {
  const peaks = new Map<number, { rssi: number; count: number }>();
  for (const n of props.networks) {
    const cur = peaks.get(n.channel);
    if (!cur) peaks.set(n.channel, { rssi: n.signal_strength, count: 1 });
    else
      peaks.set(n.channel, {
        rssi: Math.max(cur.rssi, n.signal_strength),
        count: cur.count + 1,
      });
  }

  const active = [...peaks.values()];
  const min = active.length ? Math.min(...active.map((p) => p.rssi)) : -95;
  const max = active.length ? Math.max(...active.map((p) => p.rssi)) : -30;

  const channels = Array.from({ length: 14 }, (_, i) => i + 1);
  return (
    <div className="visual-block">
      <div className="visual-title">2.4 GHz channel occupancy (peak RSSI)</div>
      <div className="wifi-spectrum">
        {channels.map((ch) => {
          const peak = peaks.get(ch);
          const height = peak ? relativeHeight(peak.rssi, min, max) : 4;
          return (
            <div
              key={ch}
              className="wifi-spectrum-cell"
              title={
                peak
                  ? `ch${ch}: ${peak.count} network(s), ${peak.rssi} dBm`
                  : `ch${ch}: idle`
              }
            >
              <div
                className="wifi-spectrum-bar"
                style={{ height: `${height}px` }}
              />
              <span className="wifi-spectrum-ch">{ch}</span>
            </div>
          );
        })}
      </div>
      {active.length > 1 ? (
        <p className="muted visual-caption">
          Bar heights scaled {min}…{max} dBm across active channels.
        </p>
      ) : null}
    </div>
  );
}