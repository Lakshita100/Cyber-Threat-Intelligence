import { useEffect, useState } from "react";
import { Finding, fetchFinding, formatTime, severityColor } from "../api";

interface Props {
  findingId: number | null;
  onClose: () => void;
}

interface Enrichment {
  cve_id?: string;
  cvss?: number | null;
  severity?: string;
  description?: string;
  published?: string;
  references?: string[];
  lookup?: string;
  [key: string]: unknown;
}

export default function FindingDetail({ findingId, onClose }: Props) {
  const [finding, setFinding] = useState<Finding | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (findingId == null) {
      setFinding(null);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    setFinding(null);
    fetchFinding(findingId)
      .then((f) => {
        if (!cancelled) setFinding(f);
      })
      .catch((e) => {
        if (!cancelled) setError(e instanceof Error ? e.message : "failed to load finding");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [findingId]);

  if (findingId == null) return null;

  const enrich = (finding?.enrichment ?? {}) as Enrichment;
  const nvdOk = enrich.lookup === "ok";

  return (
    <div className="overlay" onClick={onClose}>
      <aside
        className="drawer"
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-label="Finding detail"
      >
        <header className="drawer-header">
          <div>
            <h2>{finding ? finding.indicator_value : "Loading…"}</h2>
            <span className="drawer-sub">
              {finding ? `${finding.indicator_type} · id ${finding.id}` : ""}
            </span>
          </div>
          <button className="close-btn" onClick={onClose} aria-label="Close">
            ×
          </button>
        </header>

        {loading && <div className="drawer-body muted">Loading…</div>}

        {error && <div className="drawer-body banner error">Error: {error}</div>}

        {finding && !loading && !error && (
          <div className="drawer-body">
            <div className="detail-grid">
              <div className="detail-field">
                <span className="detail-label">Severity</span>
                {nvdOk && enrich.severity ? (
                  <span
                    className="sev-badge"
                    style={{ background: severityColor(String(enrich.severity).toLowerCase()) }}
                  >
                    {String(enrich.severity).toLowerCase()}
                  </span>
                ) : (
                  <span
                    className="sev-badge"
                    style={{ background: severityColor(finding.severity) }}
                  >
                    {finding.severity}
                  </span>
                )}
              </div>

              <div className="detail-field">
                <span className="detail-label">NVD CVSS</span>
                <span className="mono">
                  {enrich.cvss != null ? Number(enrich.cvss).toFixed(1) : "—"}
                </span>
              </div>

              <div className="detail-field">
                <span className="detail-label">Risk score</span>
                <span className="mono">{Number(finding.risk_score).toFixed(3)}</span>
              </div>

              <div className="detail-field">
                <span className="detail-label">Confidence</span>
                <span className="mono">{finding.confidence}</span>
              </div>

              <div className="detail-field">
                <span className="detail-label">Source</span>
                <span>
                  {finding.source_name}
                  {finding.source_url && (
                    <span className="mono src-url" title={finding.source_url}>
                      {" · "}
                      {finding.source_url}
                    </span>
                  )}
                </span>
              </div>

              <div className="detail-field">
                <span className="detail-label">Event</span>
                <span className="mono">{finding.event_id}</span>
              </div>

              <div className="detail-field">
                <span className="detail-label">Record id</span>
                <span className="mono">{finding.record_id ?? "—"}</span>
              </div>

              <div className="detail-field">
                <span className="detail-label">Created</span>
                <span>{formatTime(finding.created_at)}</span>
              </div>
            </div>

            {nvdOk && (
              <section className="detail-section">
                <h3>
                  {enrich.cve_id ?? finding.indicator_value}{" "}
                  <span className="muted">
                    published {enrich.published ? formatTime(enrich.published) : "n/a"}
                  </span>
                </h3>
                <p className="cve-description">{enrich.description || "No description."}</p>

                {Array.isArray(enrich.references) && enrich.references.length > 0 && (
                  <>
                    <h4>References</h4>
                    <ul className="ref-list">
                      {enrich.references.map((ref) => (
                        <li key={ref}>
                          <a href={ref} target="_blank" rel="noopener noreferrer">
                            {ref}
                          </a>
                        </li>
                      ))}
                    </ul>
                  </>
                )}
              </section>
            )}

            {!nvdOk && (
              <section className="detail-section">
                <h3>Enrichment</h3>
                <pre className="enrich-raw">{JSON.stringify(enrich, null, 2)}</pre>
              </section>
            )}
          </div>
        )}
      </aside>
    </div>
  );
}