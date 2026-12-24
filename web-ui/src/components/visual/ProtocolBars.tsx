export function ProtocolBars(props: {
  protocols: Record<string, number>;
  /** Panel heading (default: protocol mix for packet captures). */
  title?: string;
}) {
  const entries = Object.entries(props.protocols).sort((a, b) => b[1] - a[1]);
  if (entries.length === 0) return null;
  const total = entries.reduce((s, [, n]) => s + n, 0);
  const heading = props.title ?? "Protocol mix";
  return (
    <div className="visual-block">
      <div className="visual-title">{heading}</div>
      <ul className="proto-bars">
        {entries.slice(0, 6).map(([name, count]) => {
          const pct = (count / total) * 100;
          return (
            <li key={name}>
              <span className="proto-name">{name}</span>
              <span className="proto-track">
                <span className="proto-fill" style={{ width: `${pct}%` }} />
              </span>
              <span className="proto-count">
                {count} ({pct.toFixed(0)}%)
              </span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}