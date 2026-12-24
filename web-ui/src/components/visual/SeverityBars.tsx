const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

function severityClass(name: string): string {
  const n = name.toLowerCase();
  if (n.includes("crit")) return "sev-critical";
  if (n === "high") return "sev-high";
  if (n === "medium" || n === "moderate") return "sev-medium";
  if (n === "low") return "sev-low";
  return "sev-info";
}

export function SeverityBars(props: {
  counts: Record<string, number>;
  title?: string;
}) {
  const entries = Object.entries(props.counts).filter(([, n]) => n > 0);
  if (entries.length === 0) return null;
  const total = entries.reduce((s, [, n]) => s + n, 0);
  entries.sort((a, b) => {
    const ia = SEVERITY_ORDER.indexOf(a[0].toLowerCase());
    const ib = SEVERITY_ORDER.indexOf(b[0].toLowerCase());
    const ra = ia === -1 ? 99 : ia;
    const rb = ib === -1 ? 99 : ib;
    if (ra !== rb) return ra - rb;
    return b[1] - a[1];
  });
  return (
    <div className="visual-block">
      <div className="visual-title">{props.title ?? "Severity mix"}</div>
      <ul className="proto-bars">
        {entries.map(([name, count]) => {
          const pct = (count / total) * 100;
          return (
            <li key={name}>
              <span className="proto-name">{name}</span>
              <span className="proto-track">
                <span
                  className={`proto-fill ${severityClass(name)}`}
                  style={{ width: `${pct}%` }}
                />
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