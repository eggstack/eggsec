interface CollapsibleJsonProps {
  label: string;
  data: unknown;
  emptyText?: string;
}

export function CollapsibleJson({ label, data, emptyText = "No data." }: CollapsibleJsonProps) {
  const hasData = data !== null && data !== undefined;
  return (
    <details className="json-details">
      <summary>{label}</summary>
      <pre className="log">{hasData ? JSON.stringify(data, null, 2) : emptyText}</pre>
    </details>
  );
}