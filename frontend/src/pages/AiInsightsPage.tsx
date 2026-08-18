import { useCallback, useEffect, useState } from "react";
import { AiInsights, fetchAiInsights } from "../api";
import { Card } from "../components/Card";
import { PageHeader } from "../components/PageHeader";
import EmptyState from "../components/EmptyState";

export default function AiInsightsPage() {
  const [insights, setInsights] = useState<AiInsights | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setError(null);
    try {
      setInsights(await fetchAiInsights(168));
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load AI insights");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="page">
      <PageHeader
        title="AI Insights"
        subtitle={
          insights
            ? `Deterministic, evidence-based analysis · ${insights.window_hours}h window`
            : "Deterministic, evidence-based analysis (no LLM backend)"
        }
      />

      {error && <div className="banner error">Error: {error}</div>}
      {loading && <div className="banner">Analyzing…</div>}

      {!loading && insights && (
        <>
          <div className="banner method-note">
            {insights.method}
          </div>

          <Card title="Threat summary">
            <div className="ai-conclusion">{insights.threat_summary.conclusion}</div>
            <div className="chip">confidence: {insights.threat_summary.confidence}</div>
            {insights.threat_summary.evidence &&
              Object.entries(insights.threat_summary.evidence).map(([k, v]) => (
                <div key={k} className="evidence-line">
                  <span className="muted">{k}:</span> <span className="mono">{String(v)}</span>
                </div>
              ))}
          </Card>

          {insights.anomaly_detection && (
            <Card title="Anomaly detection">
              <div className="ai-conclusion">{insights.anomaly_detection.conclusion}</div>
              {insights.anomaly_detection.anomalies.length > 0 ? (
                <ul className="ref-list">
                  {insights.anomaly_detection.anomalies.map((a, i) => (
                    <li key={i}>{a}</li>
                  ))}
                </ul>
              ) : (
                <p className="muted">No anomalies detected in the window.</p>
              )}
            </Card>
          )}

          {insights.insights && insights.insights.length > 0 && (
            <Card title="Category insights">
              {insights.insights.map((ins) => (
                <div key={ins.category} className="evidence-line">
                  <span className="mono">{ins.category}:</span> {ins.note}
                </div>
              ))}
            </Card>
          )}

          {insights.recommended_actions && insights.recommended_actions.length > 0 && (
            <Card title="Recommended actions">
              {insights.recommended_actions.map((a, i) => (
                <div key={i} className="evidence-line">
                  <span className={`chip priority-${a.priority}`}>{a.priority}</span> {a.action}
                </div>
              ))}
            </Card>
          )}
        </>
      )}

      {!loading && !insights && !error && (
        <EmptyState title="No data available" detail="AI insights need findings to analyze." />
      )}
    </div>
  );
}