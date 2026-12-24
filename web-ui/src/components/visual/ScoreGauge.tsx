export function ScoreGauge(props: { label: string; percent: number }) {
  const pct = Math.min(100, Math.max(0, props.percent));
  const level =
    pct >= 80 ? "score-ok" : pct >= 50 ? "score-warn" : "score-bad";
  return (
    <div className="visual-block">
      <div className="visual-title">{props.label}</div>
      <div className="score-gauge-track">
        <span className={`score-gauge-fill ${level}`} style={{ width: `${pct}%` }} />
      </div>
      <p className="visual-caption">{pct.toFixed(1)}%</p>
    </div>
  );
}

export function ConfidenceBar(props: { confidence: number }) {
  return <ScoreGauge label="WAF confidence" percent={props.confidence} />;
}