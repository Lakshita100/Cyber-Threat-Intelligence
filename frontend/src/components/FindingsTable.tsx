import { Finding, formatTime, severityColor } from "../api";

interface Props {
  findings: Finding[];
  total: number;
  loading: boolean;
  limit: number;
  offset: number;
  onPageChange: (offset: number) => void;
  onSelect: (finding: Finding) => void;
}

export default function FindingsTable({
  findings,
  total,
  loading,
  limit,
  offset,
  onPageChange,
  onSelect,
}: Props) {
  const page = Math.floor(offset / limit);
  const pages = Math.max(1, Math.ceil(total / limit));

  return (
    <section className="table-wrap">
      <div className="table-toolbar">
        <span>
          {loading ? "Loading…" : `${total} findings`}
          {offset > 0 && ` (page ${page + 1})`}
        </span>
      </div>

      <table className="findings-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Type</th>
            <th>Indicator</th>
            <th>Source</th>
            <th>CVSS</th>
            <th>Risk</th>
            <th>Created</th>
          </tr>
        </thead>
        <tbody>
          {findings.map((f) => {
            const cvss = f.enrichment?.cvss;
            return (
              <tr
                key={f.id}
                className="clickable-row"
                onClick={() => onSelect(f)}
                title="View details"
              >
                <td>
                  <span
                    className="sev-badge"
                    style={{ background: severityColor(f.severity) }}
                  >
                    {f.severity}
                  </span>
                </td>
                <td>{f.indicator_type}</td>
                <td className="mono" title={f.indicator_value}>
                  {f.indicator_value}
                </td>
                <td>{f.source_name}</td>
                <td>{cvss != null ? Number(cvss).toFixed(1) : "—"}</td>
                <td>{f.risk_score != null ? Number(f.risk_score).toFixed(1) : "—"}</td>
                <td>{formatTime(f.created_at)}</td>
              </tr>
            );
          })}
          {!loading && findings.length === 0 && (
            <tr>
              <td colSpan={7} className="empty">
                No findings match the current filters.
              </td>
            </tr>
          )}
        </tbody>
      </table>

      {pages > 1 && (
        <div className="pagination">
          <button
            disabled={page === 0}
            onClick={() => onPageChange((page - 1) * limit)}
          >
            ‹ Prev
          </button>
          <span>
            {page + 1} / {pages}
          </span>
          <button
            disabled={page >= pages - 1}
            onClick={() => onPageChange((page + 1) * limit)}
          >
            Next ›
          </button>
        </div>
      )}
    </section>
  );
}