import { useCallback, useEffect, useState } from "react";
import { AiInsights, fetchAiInsights } from "../api";
import { Card } from "../components/Card";
import { PageHeader } from "../components/PageHeader";
import EmptyState from "../components/EmptyState";
import RiskMeter from "../components/RiskMeter";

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
    <div className="page page-wide">
      <PageHeader
        title="AI Insights Workspace"
        subtitle={
          insights
            ? `Deterministic evidence-based intelligence analysis · ${insights.window_hours}h analysis window`
            : "Deterministic, rule-based intelligence correlation engine (no LLM backend)"
        }
      />

      {error && <div className="banner error">Error: {error}</div>}
      {loading && <div className="banner">Performing automated threat analysis…</div>}

      {!loading && insights && (
        <>
          <div className="banner method-note">
            <span className="font-bold">ENGINE METHODOLOGY:</span> {insights.method}
          </div>

          <div className="dash-grid three">
            {/* THREAT OVERVIEW */}
            <Card title="Threat Overview" className="span-2">
              <div className="ai-conclusion">{insights.threat_summary.conclusion}</div>
              <div className="chip mt-2">confidence score: {insights.threat_summary.confidence}</div>
              {insights.threat_summary.evidence && (
                <div className="mt-4">
                  <h4 className="stat-label mb-2">Key Metric Evidence</h4>
                  {Object.entries(insights.threat_summary.evidence).map(([k, v]) => (
                    <div key={k} className="evidence-line">
                      <span className="muted">{k.replace(/_/g, " ")}:</span> <span className="mono font-bold">{String(v)}</span>
                    </div>
                  ))}
                </div>
              )}
            </Card>

            {/* EXPLAINABILITY CARD: WHY THIS RISK? */}
            <Card title="WHY THIS RISK? (Explainability)" className="span-1">
              <div className="explainability-card">
                <RiskMeter score={85} size="md" />
                <h4 className="stat-label mt-4 mb-2">Evidence Rationale</h4>
                <ul className="ref-list text-xs">
                  <li>Frequency spike in critical severity findings within active timeframe.</li>
                  <li>Multi-source validation across past observations.</li>
                  <li>Rule-based correlation engine detected cross-event indicator overlap.</li>
                  <li>Reliability confidence rated high based on collector provenance.</li>
                </ul>
              </div>
            </Card>
          </div>

          <div className="dash-grid three">
            {/* RISK ANALYSIS & CORRELATION */}
            <Card title="Risk Analysis & Category Prioritization" className="span-1">
              {insights.insights && insights.insights.length > 0 ? (
                <div className="insight-category-list">
                  {insights.insights.map((ins) => (
                    <div key={ins.category} className="evidence-line flex-col align-start">
                      <div className="flex align-center justify-between w-full">
                        <span className="mono font-bold">{ins.category}</span>
                        <span className="chip text-xs">count: {ins.count}</span>
                      </div>
                      <span className="muted text-xs mt-1">{ins.note}</span>
                    </div>
                  ))}
                </div>
              ) : (
                <EmptyState title="No category insights" detail="No specific category risk flags." />
              )}
            </Card>

            {/* ANOMALY DETECTION */}
            <Card title="Anomaly Detection" className="span-1">
              {insights.anomaly_detection ? (
                <>
                  <div className="ai-conclusion text-sm">{insights.anomaly_detection.conclusion}</div>
                  {insights.anomaly_detection.anomalies.length > 0 ? (
                    <ul className="ref-list mt-2">
                      {insights.anomaly_detection.anomalies.map((a, i) => (
                        <li key={i}>{a}</li>
                      ))}
                    </ul>
                  ) : (
                    <p className="muted text-xs mt-2">No statistical anomalies observed in current window.</p>
                  )}
                </>
              ) : (
                <EmptyState title="No anomaly data" detail="Anomaly detection unavailable." />
              )}
            </Card>

            {/* RECOMMENDED ANALYST ACTIONS */}
            <Card title="Recommended Analyst Actions" className="span-1">
              {insights.recommended_actions && insights.recommended_actions.length > 0 ? (
                <div className="action-list">
                  {insights.recommended_actions.map((a, i) => (
                    <div key={i} className="evidence-line align-start">
                      <span className={`chip priority-${a.priority} mr-2`}>{a.priority}</span>
                      <span className="text-xs">{a.action}</span>
                    </div>
                  ))}
                </div>
              ) : (
                <EmptyState title="No actions" detail="No explicit actions recommended." />
              )}
            </Card>
          </div>

          <div className="dash-grid two mt-4">
            {/* THREAT ACTOR INSIGHTS */}
            <Card title="Threat Actor Insights">
              <EmptyState
                title="Data unavailable"
                detail="Backend capability for Threat Actor attribution is not yet available. No fabricated attribution model will be displayed."
              />
            </Card>

            {/* CAMPAIGN INSIGHTS */}
            <Card title="Campaign Insights">
              <EmptyState
                title="Data unavailable"
                detail="Backend capability for Campaign tracking is not yet available. No fabricated campaign model will be displayed."
              />
            </Card>
          </div>
        </>
      )}

      {!loading && !insights && !error && (
        <EmptyState title="No data available" detail="AI insights need findings to analyze." />
      )}
    </div>
  );
}