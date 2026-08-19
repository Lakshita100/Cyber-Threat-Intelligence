interface RiskMeterProps {
  score: number | null | undefined;
  size?: "sm" | "md" | "lg";
  showLabel?: boolean;
}

export function getRiskColor(score: number | null | undefined): string {
  if (score == null) return "#6b7280";
  const num = score > 1 ? score : score * 100;
  if (num >= 80) return "#dc2626"; // Critical - Red
  if (num >= 60) return "#ea580c"; // High - Orange
  if (num >= 35) return "#ca8a04"; // Medium - Yellow/Amber
  return "#2563eb"; // Low - Blue
}

export function getRiskLabel(score: number | null | undefined): string {
  if (score == null) return "Unknown";
  const num = score > 1 ? score : score * 100;
  if (num >= 80) return "CRITICAL RISK";
  if (num >= 60) return "HIGH RISK";
  if (num >= 35) return "MEDIUM RISK";
  return "LOW RISK";
}

export default function RiskMeter({ score, size = "md", showLabel = true }: RiskMeterProps) {
  if (score == null) {
    return <span className="risk-meter-none muted">Unscored</span>;
  }

  const normalized = score > 1 ? Math.min(100, Math.max(0, Math.round(score))) : Math.min(100, Math.max(0, Math.round(score * 100)));
  const color = getRiskColor(normalized);
  const label = getRiskLabel(normalized);

  return (
    <div className={`risk-meter risk-meter-${size}`}>
      <div className="risk-meter-bar-bg">
        <div
          className="risk-meter-bar-fill"
          style={{ width: `${normalized}%`, backgroundColor: color }}
        />
      </div>
      <div className="risk-meter-val" style={{ color }}>
        <span className="mono font-bold">{normalized}</span>
        <span className="risk-meter-max muted">/100</span>
      </div>
      {showLabel && <span className="risk-meter-badge chip" style={{ borderColor: color, color }}>{label}</span>}
    </div>
  );
}
