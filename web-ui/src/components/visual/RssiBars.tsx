type Device = { label: string; rssi?: number | null };

const BAR_WIDTH = 100; // percent scale for CSS flex

function relativePercent(rssi: number, min: number, max: number): number {
  if (max <= min) return BAR_WIDTH;
  const t = (rssi - min) / (max - min);
  return Math.max(8, Math.round(t * BAR_WIDTH));
}

export function RssiBars(props: { title: string; devices: Device[] }) {
  const items = props.devices.filter((d) => d.rssi != null);
  if (items.length === 0) {
    return <p className="muted visual-caption">{props.title}: no RSSI data.</p>;
  }

  const rssiVals = items.map((d) => d.rssi as number);
  const min = Math.min(...rssiVals);
  const max = Math.max(...rssiVals);

  return (
    <div className="visual-block">
      <div className="visual-title">{props.title}</div>
      <ul className="rssi-bars">
        {items.map((d) => {
          const pct = relativePercent(d.rssi as number, min, max);
          return (
            <li key={d.label}>
              <span className="rssi-label">{d.label}</span>
              <span className="rssi-bar-track" aria-hidden>
                <span className="rssi-bar-fill" style={{ width: `${pct}%` }} />
              </span>
              <span className="rssi-value">{d.rssi} dBm</span>
            </li>
          );
        })}
      </ul>
      {items.length > 1 ? (
        <p className="muted visual-caption">
          Bars scaled {min}…{max} dBm in this scan.
        </p>
      ) : null}
    </div>
  );
}