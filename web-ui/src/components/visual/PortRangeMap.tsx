type PortRow = { port: number; status: string };

function statusClass(status: string): string {
  const s = status.toLowerCase();
  if (s.includes("open") && !s.includes("filtered")) return "port-open";
  if (s.includes("filter")) return "port-filtered";
  return "port-closed";
}

export function PortRangeMap(props: { ports: PortRow[] }) {
  if (props.ports.length === 0) return null;
  const nums = props.ports.map((p) => p.port);
  const min = Math.min(...nums);
  const max = Math.max(...nums);
  const span = Math.max(1, max - min);
  const slots = 48;
  const glyphSlots: Array<{ port?: number; status?: string }> = Array.from({ length: slots }, () => ({}));

  for (const p of props.ports) {
    const idx = Math.round(((p.port - min) / span) * (slots - 1));
    glyphSlots[idx] = { port: p.port, status: p.status };
  }

  const open = props.ports
    .filter((p) => p.status.toLowerCase() === "open")
    .map((p) => p.port);

  return (
    <div className="visual-block">
      <div className="visual-title">Port range map</div>
      <div className="port-map-track" role="img" aria-label={`Ports ${min} to ${max}`}>
        {glyphSlots.map((slot, i) => (
          <span
            key={i}
            className={
              slot.status ? `port-map-glyph ${statusClass(slot.status)}` : "port-map-glyph port-gap"
            }
            title={slot.port != null ? `${slot.port} ${slot.status}` : undefined}
          />
        ))}
      </div>
      <p className="muted visual-caption">
        {min}…{max}
        {open.length ? ` · open: ${open.join(", ")}` : " · no open ports"}
      </p>
    </div>
  );
}