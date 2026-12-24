type StageRow = {
  stage?: string;
  success?: boolean;
  error?: string | null;
  duration_ms?: number;
};

function icon(row: StageRow): string {
  if (row.success === false) return "✗";
  if (row.success === true) return "✓";
  return "○";
}

export function PipelineStages(props: { stages: StageRow[] }) {
  const stages = props.stages;
  if (!stages.length) return null;
  return (
    <div className="visual-block">
      <div className="visual-title">Pipeline stages</div>
      <ol className="pipeline-stages">
        {stages.map((s, i) => (
          <li
            key={`${s.stage ?? i}-${i}`}
            className={s.success === false ? "stage-failed" : s.success ? "stage-ok" : ""}
          >
            <span className="stage-icon" aria-hidden>
              {icon(s)}
            </span>
            <span className="stage-name">{String(s.stage ?? `Stage ${i + 1}`)}</span>
            {s.duration_ms != null && s.duration_ms > 0 ? (
              <span className="stage-duration">{(s.duration_ms / 1000).toFixed(1)}s</span>
            ) : null}
            {s.error ? <span className="stage-error">{s.error}</span> : null}
          </li>
        ))}
      </ol>
    </div>
  );
}