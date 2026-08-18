import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Area,
  AreaChart,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  AiInsights,
  DashboardSummary,
  Distribution,
  Finding,
  GeoDistribution,
  KnowledgeArticle,
  ThreatEvent,
  TopIoc,
  TrendPoint,
  fetchAiInsights,
  fetchDashboardDistribution,
  fetchDashboardRecent,
  fetchDashboardSummary,
  fetchDashboardTopIocs,
  fetchDashboardTrends,
  fetchGeoDistribution,
  fetchKnowledge,
  fetchThreats,
  formatRelative,
  formatTime,
  severityColor,
} from "../api";
import { Card } from "../components/Card";
import EmptyState from "../components/EmptyState";
import { PageHeader } from "../components/PageHeader";
import { SeverityBadge } from "../components/Badges";

const REFRESH_MS = 15_000;

const TREND_OPTIONS = [
  { label: "24 Hours", hours: 24 },
  { label: "7 Days", hours: 168 },
  { label: "30 Days", hours: 720 },
];

const QUICK_ACTIONS = [
  { label: "Investigate IOC", to: "/ioc-search" },
  { label: "Submit IOC", to: "/ioc-search" },
  { label: "Generate Report", to: "/reports" },
  { label: "Investigate Threat", to: "/threat-feed" },
  { label: "Open Threat Feed", to: "/threat-feed" },
  { label: "Open Research", to: "/research" },
  { label: "Create Investigation", to: "/investigations" },
];

export default function DashboardPage() {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [trends, setTrends] = useState<TrendPoint[]>([]);
  const [trendHours, setTrendHours] = useState(168);
  const [distribution, setDistribution] = useState<Distribution | null>(null);
  const [recent, setRecent] = useState<Finding[]>([]);
  const [topIocs, setTopIocs] = useState<TopIoc[]>([]);
  const [news, setNews] = useState<ThreatEvent[]>([]);
  const [geo, setGeo] = useState<GeoDistribution | null>(null);
  const [ai, setAi] = useState<AiInsights | null>(null);
  const [kb, setKb] = useState<KnowledgeArticle[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setError(null);
    try {
      const [s, t, d, r, iocs, threatNews, g, aiInsights, catalog] = await Promise.all([
        fetchDashboardSummary(),
        fetchDashboardTrends(trendHours),
        fetchDashboardDistribution(),
        fetchDashboardRecent(6),
        fetchDashboardTopIocs(10),
        fetchThreats({ limit: 6 }),
        fetchGeoDistribution(),
        fetchAiInsights(24),
        fetchKnowledge(),
      ]);
      setSummary(s);
      setTrends(t);
      setDistribution(d);
      setRecent(r);
      setTopIocs(iocs);
      setNews(threatNews.items);
      setGeo(g);
      setAi(aiInsights);
      setKb(catalog.articles.slice(0, 4));
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load dashboard");
    } finally {
      setLoading(false);
    }
  }, [trendHours]);

  useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), REFRESH_MS);
    return () => clearInterval(timer);
  }, [load]);

  return (
    <div className="page page-wide">
      <PageHeader
        title="Dashboard"
        subtitle={
          summary?.last_updated
            ? `Data freshness: ${formatRelative(summary.last_updated)} (${formatTime(summary.last_updated)})`
            : "Live platform overview"
        }
      />

      {error && <div className="banner error">Error: {error}</div>}

      {loading && !summary && <div className="banner">Loading dashboard…</div>}

      {!loading && !summary && !error && (
        <EmptyState title="No data available" detail="The dashboard has no data to display yet." />
      )}

      {summary && (
        <>
          <QuickActions />

          <div className="stats-grid">
            <SummaryStat label="Critical threats" value={summary.critical_threats} accent={summary.critical_threats > 0 ? "#dc2626" : undefined} />
            <SummaryStat label="Active IOCs" value={summary.active_iocs} />
            <SummaryStat label="Malicious IPs" value={summary.malicious_ips} />
            <SummaryStat label="Suspicious URLs" value={summary.suspicious_urls} />
            <SummaryStat label="Threat Reports" value={summary.threat_reports} />
            <SummaryStat label="AI Risk Score" value={summary.ai_risk_score != null ? `${summary.ai_risk_score}/100` : "n/a"} accent="#4f8cff" />
          </div>

          <div className="dash-grid">
            <Card
              title="Threat Trend Over Time"
              className="span-2"
              actions={
                <div className="seg-control">
                  {TREND_OPTIONS.map((o) => (
                    <button
                      key={o.hours}
                      className={`seg-btn${trendHours === o.hours ? " active" : ""}`}
                      onClick={() => setTrendHours(o.hours)}
                    >
                      {o.label}
                    </button>
                  ))}
                </div>
              }
            >
              {trends.length === 0 ? (
                <EmptyState title="No trend data" detail="No findings in the selected window." />
              ) : (
                <ThreatTrendChart trends={trends} />
              )}
            </Card>

            <Card title="Threat Distribution">
              {distribution && distribution.total > 0 ? (
                <DistributionChart distribution={distribution} />
              ) : (
                <EmptyState title="No distribution data" detail="No findings have been categorized yet." />
              )}
            </Card>
          </div>

          <div className="dash-grid three">
            <Card title="Live Threat Map" className="span-1">
              <MiniThreatMap geo={geo} />
            </Card>

            <Card title="AI Threat Assistant" className="span-1">
              {ai ? (
                <div className="ai-assistant">
                  <div className="ai-conclusion">{ai.threat_summary.conclusion}</div>
                  <div className="chip">confidence: {ai.threat_summary.confidence}</div>
                  <div className="assistant-actions">
                    <Link className="btn-link" to="/ai-insights">Full AI Insights →</Link>
                    <Link className="btn-link" to="/ioc-search">Investigate IOC →</Link>
                  </div>
                </div>
              ) : (
                <EmptyState title="No AI analysis" detail="Analysis needs findings to work with." />
              )}
            </Card>

            <Card title="Threat Intelligence News" className="span-1">
              {news.length === 0 ? (
                <EmptyState title="No news" detail="No collected intelligence yet." />
              ) : (
                <div className="news-list">
                  {news.map((n) => (
                    <div key={`${n.event_id}:${n.source_name}`} className="news-item">
                      <div className="news-head">
                        <span className="news-title">{n.title}</span>
                        <SeverityBadge severity={n.severity} />
                      </div>
                      <div className="news-meta muted">
                        {n.source_name} · {formatRelative(n.created_at)}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </Card>
          </div>

          <div className="dash-grid three">
            <Card title="Recent Threats">
              {recent.length === 0 ? (
                <EmptyState title="No findings" detail="Nothing collected recently." />
              ) : (
                <div className="mini-list">
                  {recent.map((f) => (
                    <Link
                      key={f.id}
                      className="mini-item"
                      to={`/ioc/${encodeURIComponent(f.indicator_type)}/${encodeURIComponent(f.indicator_value)}`}
                    >
                      <SeverityBadge severity={f.severity} />
                      <span className="mini-val mono">{f.indicator_value}</span>
                      <span className="mini-meta muted">{f.indicator_type} · {f.source_name}</span>
                    </Link>
                  ))}
                </div>
              )}
            </Card>

            <Card title="Top IOCs">
              {topIocs.length === 0 ? (
                <EmptyState title="No IOCs" detail="No indicators tracked yet." />
              ) : (
                <table className="mini-table">
                  <thead>
                    <tr>
                      <th>Indicator</th>
                      <th>Type</th>
                      <th>Risk</th>
                      <th>Severity</th>
                      <th>Seen</th>
                    </tr>
                  </thead>
                  <tbody>
                    {topIocs.map((ioc) => (
                      <tr key={`${ioc.indicator_type}:${ioc.indicator_value}`}>
                        <td className="mono">{ioc.indicator_value}</td>
                        <td className="muted">{ioc.indicator_type}</td>
                        <td className="mono">{ioc.max_risk != null ? `${ioc.max_risk}/100` : "—"}</td>
                        <td>
                          <SeverityBadge severity={ioc.severity} />
                        </td>
                        <td className="muted">{formatRelative(ioc.last_seen)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </Card>

            <Card title="Trending Threats">
              {distribution && distribution.by_type.length > 0 ? (
                <div className="chip-row">
                  {distribution.by_type.map((t) => (
                    <span className="chip" key={t.key}>
                      {t.key}: {t.count}
                    </span>
                  ))}
                </div>
              ) : (
                <EmptyState title="No trending threats" detail="No indicator types observed yet." />
              )}
            </Card>

            <Card title="Knowledge Base" className="span-2">
              {kb.length === 0 ? (
                <EmptyState title="No articles" detail="Knowledge base is empty." />
              ) : (
                <div className="kb-mini-grid">
                  {kb.map((a) => (
                    <Link key={a.id} className="kb-mini-item" to="/knowledge">
                      <div className="kb-mini-title">{a.title}</div>
                      <div className="kb-mini-meta muted">{a.category} · {a.summary}</div>
                    </Link>
                  ))}
                </div>
              )}
            </Card>
          </div>
        </>
      )}
    </div>
  );
}

function SummaryStat({ label, value, accent }: { label: string; value: string | number; accent?: string }) {
  return (
    <div className="stat">
      <div className="stat-label">{label}</div>
      <div className="stat-value" style={accent ? { color: accent } : undefined}>
        {value}
      </div>
    </div>
  );
}

function QuickActions() {
  return (
    <div className="quick-actions">
      {QUICK_ACTIONS.map((a) => (
        <Link key={a.label} className="qa-btn" to={a.to}>
          {a.label}
        </Link>
      ))}
    </div>
  );
}

function ThreatTrendChart({ trends }: { trends: TrendPoint[] }) {
  const data = trends.map((t) => ({
    time: new Date(t.time).toLocaleString(undefined, {
      month: "short",
      day: "numeric",
      hour: "2-digit",
    }),
    critical: t.critical,
    high: t.high,
    medium: t.medium,
    low: t.low,
    total: t.count,
  }));
  return (
    <ResponsiveContainer width="100%" height={240}>
      <AreaChart data={data}>
        <XAxis dataKey="time" stroke="#8b95a8" tick={{ fontSize: 11 }} />
        <YAxis stroke="#8b95a8" tick={{ fontSize: 11 }} allowDecimals={false} />
        <Tooltip contentStyle={{ background: "#171e2e", border: "1px solid #2a3548" }} />
        <Legend wrapperStyle={{ fontSize: 12 }} />
        <Area type="monotone" dataKey="total" name="Total" stroke="#4f8cff" fill="#4f8cff22" />
        <Area type="monotone" dataKey="critical" name="Critical" stroke="#dc2626" fill="#dc262622" />
        <Area type="monotone" dataKey="high" name="High" stroke="#ea580c" fill="#ea580c22" />
        <Area type="monotone" dataKey="medium" name="Medium" stroke="#ca8a04" fill="#ca8a0422" />
      </AreaChart>
    </ResponsiveContainer>
  );
}

function DistributionChart({ distribution }: { distribution: Distribution }) {
  const palette = ["#4f8cff", "#8b5cf6", "#22d3ee", "#34d399", "#fbbf24", "#f87171", "#a78bfa", "#6b7280"];
  const byType = distribution.by_type;
  return (
    <div className="distribution-wrap">
      <ResponsiveContainer width="100%" height={200}>
        <PieChart>
          <Pie data={byType} dataKey="count" nameKey="key" cx="50%" cy="50%" innerRadius={48} outerRadius={78} paddingAngle={2}>
            {byType.map((entry, i) => (
              <Cell key={entry.key} fill={palette[i % palette.length]} />
            ))}
          </Pie>
          <Tooltip contentStyle={{ background: "#171e2e", border: "1px solid #2a3548" }} />
        </PieChart>
      </ResponsiveContainer>
      <div className="donut-legend">
        {byType.map((t, i) => (
          <div key={t.key} className="donut-row">
            <span className="donut-swatch" style={{ background: palette[i % palette.length] }} />
            <span>{t.key}</span>
            <span className="donut-count mono">{t.count}</span>
          </div>
        ))}
        {distribution.by_severity.length > 0 && (
          <div className="donut-sev">
            {distribution.by_severity.map((s) => (
              <span key={s.key} className="chip" style={{ color: severityColor(s.key) }}>
                {s.key}: {s.count}
              </span>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

function MiniThreatMap({ geo }: { geo: GeoDistribution | null }) {
  if (!geo) return <div className="banner">Loading geolocation…</div>;
  return (
    <div className="mini-map">
      <div className="mini-map-stats">
        <div className="mini-map-stat">
          <div className="stat-label">Threat IPs</div>
          <div className="mini-map-value mono">{geo.total_ips}</div>
        </div>
        <div className="mini-map-stat">
          <div className="stat-label">Resolved</div>
          <div className="mini-map-value mono">{geo.resolved}</div>
        </div>
        <div className="mini-map-stat">
          <div className="stat-label">Unresolved</div>
          <div className="mini-map-value mono">{geo.unresolved}</div>
        </div>
      </div>
      {geo.countries.length === 0 ? (
        <EmptyState
          icon="◎"
          title="No geolocation data"
          detail={geo.note || "A geolocation provider is not configured."}
        />
      ) : (
        <ul className="ref-list">
          {geo.countries.map((c) => (
            <li key={c.country} className="mono">
              {c.country}: {c.count}
            </li>
          ))}
        </ul>
      )}
      <Link className="btn-link" to="/threat-map">Open Threat Map →</Link>
    </div>
  );
}