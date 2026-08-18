import { useCallback, useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { IocDetail, fetchAiIocExplanation, fetchIocDetail } from "../api";
import { Card } from "../components/Card";
import { PageHeader } from "../components/PageHeader";
import { SeverityBadge } from "../components/Badges";
import EmptyState from "../components/EmptyState";

export default function IocDetailPage() {
  const { type = "", value = "" } = useParams<{ type: string; value: string }>();
  const [detail, setDetail] = useState<IocDetail | null>(null);
  const [ai, setAi] = useState<{ conclusion: string; confidence: string; evidence: string[] } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const d = await fetchIocDetail(type, value);
      setDetail(d);
      try {
        setAi(await fetchAiIocExplanation(type, value));
      } catch {
        setAi(null);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load IOC");
    } finally {
      setLoading(false);
    }
  }, [type, value]);

  useEffect(() => {
    void load();
  }, [load]);

  if (loading) return <div className="banner">Loading IOC…</div>;

  if (error) {
    return (
      <div className="page">
        <PageHeader title="IOC Investigation" />
        <div className="banner error">Error: {error}</div>
        <EmptyState title="Not found" detail="No findings reference this IOC." />
      </div>
    );
  }

  if (!detail) return <EmptyState title="No data available" />;

  return (
    <div className="page">
      <PageHeader
        title={`${type}:${detail.indicator.value}`}
        subtitle="IOC investigation · aggregate evidence from real findings"
      />

      <div className="stats-grid small">
        <div className="stat">
          <div className="stat-label">First seen</div>
          <div className="stat-value mono">{detail.first_seen ? new Date(detail.first_seen).toLocaleDateString() : "—"}</div>
        </div>
        <div className="stat">
          <div className="stat-label">Last seen</div>
          <div className="stat-value mono">{detail.last_seen ? new Date(detail.last_seen).toLocaleDateString() : "—"}</div>
        </div>
        <div className="stat">
          <div className="stat-label">Sources</div>
          <div className="stat-value mono">{detail.distinct_sources}</div>
        </div>
        <div className="stat">
          <div className="stat-label">Observations</div>
          <div className="stat-value mono">{detail.finding_count}</div>
        </div>
        <div className="stat">
          <div className="stat-label">Max risk</div>
          <div className="stat-value mono">{detail.max_risk != null ? `${detail.max_risk}/100` : "—"}</div>
        </div>
        <div className="stat">
          <div className="stat-label">Best confidence</div>
          <div className="stat-value mono">{detail.best_confidence != null ? `${detail.best_confidence}%` : "—"}</div>
        </div>
      </div>

      <div className="dash-grid">
        <Card title="AI analysis (evidence-based, no LLM)" className="span-2">
          {ai ? (
            <>
              <div className="ai-conclusion">
                {ai.conclusion}
                {ai.confidence && <span className="chip">confidence: {ai.confidence}</span>}
              </div>
              {ai.evidence.length > 0 && (
                <ul className="ref-list">
                  {ai.evidence.map((line, i) => (
                    <li key={i}>{line}</li>
                  ))}
                </ul>
              )}
            </>
          ) : (
            <EmptyState title="No AI analysis" detail="Analysis unavailable for this IOC." />
          )}
        </Card>

        <Card title="Sources" className="span-2">
          {detail.sources.length === 0 ? (
            <EmptyState title="No sources" />
          ) : (
            <ul className="ref-list">
              {detail.sources.map((s) => (
                <li key={s} className="mono">
                  {s}
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card title="Evidence findings" className="span-2">
          {detail.findings.length === 0 ? (
            <EmptyState title="No evidence" />
          ) : (
            <table className="findings-table">
              <thead>
                <tr>
                  <th>Event</th>
                  <th>Source</th>
                  <th>Severity</th>
                  <th>Risk</th>
                  <th>Confidence</th>
                  <th>Seen</th>
                </tr>
              </thead>
              <tbody>
                {detail.findings.map((f) => (
                  <tr key={f.id}>
                    <td className="mono">{f.event_id}</td>
                    <td>{f.source_name}</td>
                    <td>
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td className="mono">{Math.round(f.risk_score * 100)}/100</td>
                    <td className="mono">{Math.round(f.confidence * 100)}%</td>
                    <td className="muted">{new Date(f.created_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>
    </div>
  );
}