type Device = { label: string; rssi?: number | null };

function barLevel(rssi: number): number {
  const clamped = Math.min(-30, Math.max(-95, rssi));
  return Math.round(((clamped + 95) / 65) * 8);
}

export function RssiBars(props: { title: string; devices: Device[] }) {
  const items = props.devices.filter((d) => d.rssi != null);
  if (items.length === 0) {
    return <p className="muted visual-caption">{props.title}: no RSSI data.</p>;
  }
  return (
    <div className="visual-block">
      <div className="visual-title">{props.title}</div>
      <ul className="rssi-bars">
        {items.map((d) => {
          const level = barLevel(d.rssi as number);
          return (
            <li key={d.label}>
              <span className="rssi-label">{d.label}</span>
              <span className="rssi-bar-track" aria-hidden>
                {Array.from({ length: 8 }, (_, i) => (
                  <span key={i} className={i < level ? "rssi-bar-fill" : "rssi-bar-empty"} />
                ))}
              </span>
              <span className="rssi-value">{d.rssi} dBm</span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}