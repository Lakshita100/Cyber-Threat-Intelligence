import { Summary, severityColor } from "../api";

export default function SummaryCards({ summary }: { summary: Summary }) {
  const sevEntries = Object.entries(summary.by_severity).sort(
    ([a], [b]) => order(a) - order(b),
  );

  return (
    <section className="summary-cards">
      <div className="card total">
        <span className="card-label">Total findings</span>
        <span className="card-value">{summary.total}</span>
      </div>

      {sevEntries.map(([sev, count]) => (
        <div key={sev} className="card severity">
          <span className="card-label" style={{ color: severityColor(sev) }}>
            {sev}
          </span>
          <span className="card-value">{count}</span>
        </div>
      ))}

      <div className="card types">
        <span className="card-label">By type</span>
        <div className="type-chips">
          {Object.entries(summary.by_type).map(([t, n]) => (
            <span key={t} className="chip">
              {t}: {n}
            </span>
          ))}
        </div>
      </div>
    </section>
  );
}

const SEV_ORDER = ["critical", "high", "medium", "low", "info", "none"];
function order(s: string): number {
  const i = SEV_ORDER.indexOf(s);
  return i === -1 ? SEV_ORDER.length : i;
}