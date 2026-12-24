export type PercentilePoint = { label: string; ms: number };

export function LatencyPercentiles(props: { points: PercentilePoint[] }) {
  const points = props.points.filter((p) => Number.isFinite(p.ms));
  if (points.length === 0) return null;
  const max = Math.max(...points.map((p) => p.ms), 1);
  return (
    <div className="visual-block">
      <div className="visual-title">Latency distribution</div>
      <ul className="proto-bars">
        {points.map((p) => {
          const pct = (p.ms / max) * 100;
          return (
            <li key={p.label}>
              <span className="proto-name">{p.label}</span>
              <span className="proto-track">
                <span className="proto-fill" style={{ width: `${pct}%` }} />
              </span>
              <span className="proto-count">{p.ms.toFixed(1)} ms</span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}