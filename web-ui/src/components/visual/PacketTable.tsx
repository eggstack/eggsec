type PacketRow = {
  index?: number;
  summary?: string;
  size?: number;
  protocol?: string;
  hex_preview?: string;
};

export function PacketTable(props: { packets: PacketRow[] }) {
  const rows = props.packets;
  if (!rows.length) return null;
  return (
    <div className="visual-block">
      <div className="visual-title">Captured packets (preview)</div>
      <table className="data-table">
        <thead>
          <tr>
            <th>#</th>
            <th>Summary</th>
            <th>Proto</th>
            <th>Size</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((p) => (
            <tr key={p.index ?? p.summary}>
              <td>{p.index ?? "—"}</td>
              <td>
                <div>{p.summary ?? "—"}</div>
                {p.hex_preview ? (
                  <code className="hex-preview">{p.hex_preview}</code>
                ) : null}
              </td>
              <td>{p.protocol ?? "—"}</td>
              <td>{p.size != null ? `${p.size} B` : "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}