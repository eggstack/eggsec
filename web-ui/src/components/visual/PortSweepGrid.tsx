/** Matches `EXPOSED_SERVICE_PORTS` in eggsec wireless/lan_exposed_services.rs */
const LAN_SWEEP_PORTS = [
  21, 22, 23, 445, 3306, 3389, 5432, 5900, 6379, 8080, 9200, 27017,
] as const;

function cellClass(open: boolean): string {
  return open ? "port-sweep-cell port-open" : "port-sweep-cell port-closed";
}

export function PortSweepGrid(props: { openPorts: Iterable<number>; caption?: string }) {
  const open = new Set(props.openPorts);
  return (
    <div className="visual-block">
      <div className="visual-title">LAN port sweep (12 services)</div>
      {props.caption ? <p className="muted visual-caption">{props.caption}</p> : null}
      <div className="port-sweep-grid" role="img" aria-label="Probed LAN service ports">
        {LAN_SWEEP_PORTS.map((port) => {
          const isOpen = open.has(port);
          return (
            <div key={port} className={cellClass(isOpen)} title={isOpen ? `${port} open` : `${port} closed`}>
              <span className="port-sweep-glyph" aria-hidden>
                {isOpen ? "█" : "░"}
              </span>
              <span className="port-sweep-port">{port}</span>
              <span className="port-sweep-state muted">{isOpen ? "open" : "closed"}</span>
            </div>
          );
        })}
      </div>
      <p className="muted visual-caption">█ open on any live host · ░ not seen open in this sweep</p>
    </div>
  );
}