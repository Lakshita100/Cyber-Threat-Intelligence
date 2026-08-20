import { useCallback, useEffect, useMemo, useState } from "react";
import { AiInsights, fetchAiInsights } from "../api";
import { Card } from "../components/Card";
import { PageHeader } from "../components/PageHeader";
import EmptyState from "../components/EmptyState";
import RiskMeter, { getRiskColor } from "../components/RiskMeter";
import {
  MetricEntry,
  NormalizedAiInsights,
  RiskRow,
  fmtDate,
  fmtInt,
  fmtPct,
  fmtRelative,
  normalizeAiInsightsResponse,
} from "../lib/aiInsights";

const SEV_COLORS: Record<string, string> = {
  critical: "#dc2626",
  high: "#ea580c",
  medium: "#ca8a04",
  low: "#2563eb",
  info: "#4f8cff",
  none: "#6b7280",
  unknown: "#6b7280",
};

const CONF_COLORS: Record<string, string> = {
  high: "#22c55e",
  medium: "#ca8a04",
  low: "#2563eb",
  none: "#6b7280",
};

export default function AiInsightsPage() {
  const [insights, setInsights] = useState<AiInsights | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setError(null);
    setLoading(true);
    try {
      setInsights(await fetchAiInsights(168));
    } catch (e) {
      setInsights(null);
      setError(e instanceof Error ? e.message : "failed to load AI insights");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const normalized = useMemo(() => normalizeAiInsightsResponse(insights), [insights]);
  const hasData = normalized.overview.totalFindings > 0;

  return (
    <div className="page page-wide">
      <PageHeader
        title="AI Insights Workspace"
        subtitle={
          insights
            ? `Deterministic evidence-based intelligence analysis · ${normalized.windowHours}h analysis window · ${fmtDate(normalized.generatedAt)}`
            : "Deterministic, rule-based intelligence correlation engine (no LLM backend)"
        }
      />

      {error && (
        <div className="banner error ai-state-banner">
          <div>
            <div className="ai-state-title">Unable to load this intelligence section</div>
            <div className="ai-state-detail">{error}</div>
          </div>
          <button className="btn-primary ai-retry" onClick={() => void load()}>Retry</button>
        </div>
      )}

      {loading && <div className="banner ai-loading"><span className="spinner" /> Performing automated threat analysis…</div>}

      {!loading && !error && insights && !hasData && (
        <EmptyState
          title="No evidence available for this analysis window"
          detail={`No findings were collected in the last ${normalized.windowHours} hours. New intelligence will appear here as collectors deliver data.`}
        />
      )}

      {!loading && !error && insights && hasData && (
        <>
          <div className="banner method-note">
            <span className="font-bold">ENGINE METHODOLOGY:</span> {normalized.method}
          </div>

          {/* ── ROW 1: Threat Overview + Explainability ── */}
          <div className="dash-grid three">
            <Card title="Threat Overview" className="span-2">
              <div className="ai-conclusion">{normalized.threatSummaryConclusion}</div>
              <ThreatOverview normalized={normalized} />
              <div className="ai-freshness">
                <span>Analysis window: <b>{normalized.windowHours}h</b></span>
                <span>Findings analyzed: <b>{fmtInt(normalized.overview.totalFindings)}</b></span>
                <span>Sources analyzed: <b>{fmtInt(normalized.overview.uniqueSources)}</b></span>
                <span>Last data update: <b>{fmtDate(normalized.overview.lastUpdated)}</b></span>
              </div>
            </Card>

            <Card title="WHY THIS RISK? (Explainability)">
              <Explainability normalized={normalized} />
            </Card>
          </div>

          {/* ── ROW 2: Key Metric Evidence + IOC Prioritization ── */}
          <div className="dash-grid three">
            <Card title="Key Metric Evidence" className="span-2">
              <div className="ai-metric-grid">
                <CountColumn title="Severity" entries={normalized.severityCounts} sevColors />
                <CountColumn title="Indicator Types" entries={normalized.typeCounts} />
                <CountColumn title="Categories" entries={normalized.categoryCounts} />
                <CountColumn title="Sources" entries={normalized.sourceCounts} />
              </div>
            </Card>

            <Card title="IOC Prioritization">
              <IocPrioritization normalized={normalized} />
            </Card>
          </div>

          {/* ── ROW 3: Risk Analysis + Anomaly Detection ── */}
          <div className="dash-grid three">
            <Card title="Risk Analysis & Category Prioritization" className="span-2">
              <RiskAnalysis normalized={normalized} />
            </Card>

            <Card title="Anomaly Detection">
              <AnomalyDetection normalized={normalized} />
            </Card>
          </div>

          {/* ── ROW 4: Actions + Actors + Campaigns ── */}
          <div className="dash-grid three">
            <Card title="Recommended Analyst Actions">
              <Recommendations normalized={normalized} />
            </Card>

            <Card title="Threat Actor Insights">
              <ThreatActors normalized={normalized} />
            </Card>

            <Card title="Campaign Insights">
              <Campaigns normalized={normalized} />
            </Card>
          </div>
        </>
      )}
    </div>
  );
}

/* ─── Threat Overview ─────────────────────────────────────────────── */

function ThreatOverview({ normalized }: { normalized: NormalizedAiInsights }) {
  const o = normalized.overview;
  const metrics = [
    { label: "Total Findings", value: fmtInt(o.totalFindings), accent: "#a8c4ff" },
    { label: "Unique IOCs", value: fmtInt(o.uniqueIocs), accent: "#4f8cff" },
    { label: "Unique Sources", value: fmtInt(o.uniqueSources), accent: "#2dd4bf" },
    { label: "Indicator Types", value: fmtInt(o.indicatorTypeCount), accent: "#a78bfa" },
    { label: "Critical", value: fmtInt(o.criticalCount), accent: "#ff5b6e" },
    { label: "High", value: fmtInt(o.highCount), accent: "#fb923c" },
    { label: "Medium", value: fmtInt(o.mediumCount), accent: "#facc15" },
    { label: "Low", value: fmtInt(o.lowCount), accent: "#60a5fa" },
  ];
  return (
    <>
      <div className="ai-metric-strip">
        {metrics.map((m) => (
          <div key={m.label} className="ai-metric-cell">
            <div className="ai-metric-value" style={{ color: m.accent }}>{m.value}</div>
            <div className="ai-metric-label">{m.label}</div>
          </div>
        ))}
      </div>
      <div className="ai-overview-extra">
        <div className="chip">most frequent type: <b>{o.mostFrequentType ?? "—"}</b></div>
        <div className="chip">most frequent category: <b>{o.mostFrequentCategory ?? "—"}</b></div>
        <div className="chip">avg risk: <b>{o.avgRisk != null ? `${o.avgRisk}/100` : "—"}</b></div>
        <div className="chip">max risk: <b>{o.maxRisk != null ? `${o.maxRisk}/100` : "—"}</b></div>
        <div className="chip">earliest seen: <b>{fmtRelative(o.earliestSeen)}</b></div>
      </div>
    </>
  );
}

/* ─── Explainability: Risk + Confidence ──────────────────────────── */

function Explainability({ normalized }: { normalized: NormalizedAiInsights }) {
  const c = normalized.confidence;
  return (
    <div className="explainability-card">
      <RiskMeter score={c.riskScore} size="md" />
      <div className="ai-conf-row">
        <div className="ai-conf-pill">
          <span className="ai-conf-label">RISK</span>
          <span className="ai-conf-value" style={{ color: getRiskColor(c.riskScore) }}>
            {c.riskScore != null ? `${c.riskScore}/100` : "—"}
          </span>
          <span className="ai-conf-level" style={{ color: getRiskColor(c.riskScore) }}>
            {c.riskLevel?.toUpperCase() ?? "NONE"}
          </span>
        </div>
        <div className="ai-conf-pill">
          <span className="ai-conf-label">CONFIDENCE</span>
          <span className="ai-conf-level" style={{ color: CONF_COLORS[c.confidenceLevel] ?? "#6b7280" }}>
            {c.confidenceLevel?.toUpperCase() ?? "NONE"}
          </span>
          <span className="ai-conf-hint muted">
            {confidenceHint(c.confidenceLevel)}
          </span>
        </div>
      </div>
      <h4 className="stat-label mt-2 mb-1">Evidence Rationale</h4>
      {c.reasons.length > 0 ? (
        <ul className="ai-evidence-list">
          {c.reasons.map((r, i) => (
            <li key={i}>✓ {r}</li>
          ))}
        </ul>
      ) : (
        <p className="muted text-xs">No evidence scored for this window.</p>
      )}
    </div>
  );
}

function confidenceHint(level: string): string {
  switch (level) {
    case "high":
      return "multiple independent, reliable sources";
    case "medium":
      return "multiple observations, limited corroboration";
    case "low":
      return "single source or weak evidence";
    default:
      return "no evidence analyzed";
  }
}

/* ─── Key Metric Evidence ────────────────────────────────────────── */

function CountColumn({
  title,
  entries,
  sevColors,
}: {
  title: string;
  entries: MetricEntry[];
  sevColors?: boolean;
}) {
  const max = Math.max(1, ...entries.map((e) => e.count));
  return (
    <div className="ai-count-col">
      <h4 className="ai-count-title">{title}</h4>
      {entries.length === 0 ? (
        <p className="muted text-xs">No data</p>
      ) : (
        <div className="ai-count-list">
          {entries.map((e) => {
            const color = sevColors ? SEV_COLORS[e.key] ?? "#6b7280" : "#4f8cff";
            const width = Math.max(4, Math.round((e.count / max) * 100));
            return (
              <div key={e.key} className="ai-count-row">
                <span className="ai-count-label" style={{ color }}>{e.label}</span>
                <div className="ai-count-bar-bg">
                  <div className="ai-count-bar-fill" style={{ width: `${width}%`, backgroundColor: color }} />
                </div>
                <span className="ai-count-num">{fmtInt(e.count)}</span>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

/* ─── IOC Prioritization ─────────────────────────────────────────── */

function IocPrioritization({ normalized }: { normalized: NormalizedAiInsights }) {
  const p = normalized.iocPrioritization;
  if (p.items.length === 0) {
    return <EmptyState title="No IOCs to prioritize" detail={p.conclusion} />;
  }
  return (
    <div className="ai-inner-scroll">
      <p className="muted text-xs mb-1">{p.conclusion}</p>
      {p.items.map((ioc) => (
        <div key={`${ioc.indicatorType}:${ioc.indicatorValue}`} className="ai-ioc-item">
          <div className="ai-ioc-head">
            <span className="ai-ioc-value">{ioc.indicatorValue}</span>
            <span className="chip text-xs">{ioc.indicatorType}</span>
          </div>
          <div className="ai-ioc-meta">
            <span style={{ color: ioc.maxRisk != null ? getRiskColor(ioc.maxRisk) : "#6b7280" }}>
              risk {ioc.maxRisk != null ? `${ioc.maxRisk}/100` : "—"}
            </span>
            <span>{ioc.sources.length > 0 ? `${ioc.sources.length} source(s)` : "—"}</span>
            <span>{fmtRelative(ioc.lastSeen)}</span>
          </div>
        </div>
      ))}
      {p.total > p.items.length && (
        <p className="muted text-xs mt-1">Showing top {p.items.length} of {fmtInt(p.total)} indicators.</p>
      )}
    </div>
  );
}

/* ─── Risk Analysis & Category Prioritization ────────────────────── */

function RiskAnalysis({ normalized }: { normalized: NormalizedAiInsights }) {
  const ra = normalized.riskAnalysis;
  const cats = ra.categories.filter((r) => r.count > 0);
  const types = ra.types.filter((r) => r.count > 0);
  const sources = ra.sources.filter((r) => r.count > 0);

  return (
    <div>
      <p className="muted text-xs mb-2">{ra.conclusion} · confidence <b>{ra.confidence}</b></p>
      <RiskTable title="Category priority" rows={cats.slice(0, 8)} />
      <div className="ai-risk-subgrid">
        <RiskTable title="By indicator type" rows={types.slice(0, 6)} compact />
        <RiskTable title="By source" rows={sources.slice(0, 6)} compact />
      </div>
    </div>
  );
}

function RiskTable({ title, rows, compact }: { title: string; rows: RiskRow[]; compact?: boolean }) {
  if (rows.length === 0) {
    return (
      <div className={compact ? "" : "mb-2"}>
        <h4 className="ai-count-title">{title}</h4>
        <p className="muted text-xs">No category insights for this dimension.</p>
      </div>
    );
  }
  return (
    <div className="ai-table-wrap">
      <table className="mini-table ai-table">
        <thead>
          <tr>
            <th>{title}</th>
            <th className="ai-num">Findings</th>
            {!compact && <th className="ai-num">Avg Risk</th>}
            <th className="ai-num">Max Risk</th>
            {!compact && <th className="ai-num">Crit/High</th>}
            <th className="ai-num">%</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.key}>
              <td className="ai-cap">{r.key}</td>
              <td className="ai-num">{fmtInt(r.count)}</td>
              {!compact && <td className="ai-num">{r.avgRisk != null ? r.avgRisk : "—"}</td>}
              <td className="ai-num" style={{ color: r.maxRisk != null ? getRiskColor(r.maxRisk) : "#6b7280", fontWeight: 700 }}>
                {r.maxRisk != null ? r.maxRisk : "—"}
              </td>
              {!compact && <td className="ai-num" style={{ color: r.criticalHighCount > 0 ? "#fb7185" : "#6b7280" }}>{fmtInt(r.criticalHighCount)}</td>}
              <td className="ai-num muted">{fmtPct(r.percentage)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/* ─── Anomaly Detection ──────────────────────────────────────────── */

function AnomalyDetection({ normalized }: { normalized: NormalizedAiInsights }) {
  const a = normalized.anomalies;
  const s = normalized.anomalySummary;

  const changeText =
    s.changePercent != null
      ? `${s.changePercent >= 0 ? "+" : ""}${s.changePercent}%`
      : "no prior window data";

  return (
    <div>
      {a.length === 0 ? (
        <div className="ai-anomaly-clean">
          <div className="ai-anomaly-badge">NO SIGNIFICANT ANOMALIES</div>
          <p className="muted text-xs mt-2">
            Analyzed {fmtInt(s.analyzedFindings)} findings across the last {s.currentWindowHours} hours.
          </p>
          <p className="muted text-xs">
            Baseline comparison: previous {s.baselineWindowHours}-hour window (
            {s.previousTotal != null ? fmtInt(s.previousTotal) : "no prior data"} findings, delta {changeText}).
          </p>
          <p className="muted text-xs">
            Critical/high: {fmtInt(s.currentCriticalHigh)}
            {s.previousCriticalHigh != null ? ` (previous ${fmtInt(s.previousCriticalHigh)})` : " (no prior baseline)"}.
          </p>
        </div>
      ) : (
        <>
          <p className="muted text-xs mb-1">Baseline: current {s.currentWindowHours}h vs previous {s.baselineWindowHours}h (delta {changeText}).</p>
          <div className="ai-anomaly-list">
            {a.map((an, i) => (
              <div key={i} className="ai-anomaly-item" style={{ borderLeftColor: SEV_COLORS[an.severity] ?? "#6b7280" }}>
                <div className="ai-anomaly-title">
                  {an.title}
                  {an.magnitude != null && <span className="chip text-xs">{an.magnitude >= 0 ? "+" : ""}{an.magnitude}</span>}
                </div>
                <div className="ai-anomaly-detail">{an.detail}</div>
                <div className="ai-anomaly-conf">confidence: {an.confidence}</div>
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  );
}

/* ─── Recommendations ────────────────────────────────────────────── */

function Recommendations({ normalized }: { normalized: NormalizedAiInsights }) {
  const items = normalized.recommendations;
  if (items.length === 0) {
    return <EmptyState title="No actions" detail="No explicit actions recommended for this window." />;
  }
  return (
    <div className="ai-inner-scroll">
      {items.map((a, i) => (
        <div key={i} className="ai-action-item">
          <div className="ai-action-head">
            <span className={`chip priority-${a.priority}`}>{a.priority}</span>
            <span className="muted text-xs">{a.action}</span>
          </div>
          {a.reason && <div className="ai-action-reason">↳ {a.reason}</div>}
        </div>
      ))}
    </div>
  );
}

/* ─── Threat Actor Insights ──────────────────────────────────────── */

function ThreatActors({ normalized }: { normalized: NormalizedAiInsights }) {
  const t = normalized.threatActors;
  const clusters = t.infrastructureClusters;

  return (
    <div>
      {!t.available && (
        <div className="ai-note">
          <div className="ai-note-title">THREAT ACTOR ATTRIBUTION</div>
          <p className="muted text-xs">{t.note}</p>
        </div>
      )}
      {clusters.length > 0 && (
        <>
          <h4 className="ai-count-title mt-2">Top infrastructure clusters (shared sources)</h4>
          <div className="ai-inner-scroll">
            {clusters.map((c, i) => (
              <div key={i} className="ai-cluster-item">
                <div className="ai-cluster-head">
                  <span className="ai-cluster-value">{c.indicatorValue}</span>
                  <span className="chip text-xs">{c.indicatorType ?? "—"}</span>
                </div>
                <div className="ai-cluster-meta">
                  <span style={{ color: c.maxRisk != null ? getRiskColor(c.maxRisk) : "#6b7280" }}>
                    risk {c.maxRisk != null ? `${c.maxRisk}/100` : "—"}
                  </span>
                  <span>{fmtInt(c.indicatorCount)} observation(s)</span>
                  <span>{c.sourceCount} source(s): {c.sources.join(", ")}</span>
                </div>
              </div>
            ))}
          </div>
        </>
      )}
      {clusters.length === 0 && (
        <p className="muted text-xs mt-2">No cross-source infrastructure clusters detected in this window.</p>
      )}
    </div>
  );
}

/* ─── Campaign Insights ──────────────────────────────────────────── */

function Campaigns({ normalized }: { normalized: NormalizedAiInsights }) {
  const c = normalized.campaigns;
  const clusters = c.clusters;

  return (
    <div>
      {!c.available && (
        <div className="ai-note">
          <div className="ai-note-title">EMERGING ACTIVITY CLUSTERS</div>
          <p className="muted text-xs">{c.note}</p>
        </div>
      )}
      {clusters.length > 0 && (
        <div className="ai-inner-scroll">
          {clusters.map((cl, i) => (
            <div key={i} className="ai-cluster-item">
              <div className="ai-cluster-head">
                <span className="ai-cluster-value">{cl.eventId}</span>
                <span className="chip text-xs">{fmtInt(cl.indicatorCount)} IOCs</span>
              </div>
              <div className="ai-cluster-meta">
                <span style={{ color: cl.maxRisk != null ? getRiskColor(cl.maxRisk) : "#6b7280" }}>
                  risk {cl.maxRisk != null ? `${cl.maxRisk}/100` : "—"}
                </span>
                <span>{cl.sourceCount} source(s)</span>
                <span>first {fmtRelative(cl.firstSeen)}</span>
              </div>
            </div>
          ))}
        </div>
      )}
      {clusters.length === 0 && (
        <p className="muted text-xs mt-2">No collection-event clusters detected in this window.</p>
      )}
    </div>
  );
}