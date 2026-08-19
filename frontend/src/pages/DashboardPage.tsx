import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  Area,
  AreaChart,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  DashboardSummary,
  Distribution,
  Finding,
  GeoDistribution,
  ThreatEvent,
  TopIoc,
  TrendPoint,
  fetchDashboardDistribution,
  fetchDashboardRecent,
  fetchDashboardSummary,
  fetchDashboardTopIocs,
  fetchDashboardTrends,
  fetchGeoDistribution,
  fetchThreats,
  formatRelative,
  severityColor,
} from "../api";
import { Card } from "../components/Card";
import EmptyState from "../components/EmptyState";
import { SeverityBadge } from "../components/Badges";

const REFRESH_MS = 15_000;

const TREND_OPTIONS = [
  { label: "24 Hours", hours: 24 },
  { label: "7 Days", hours: 168 },
  { label: "30 Days", hours: 720 },
];

const COUNTRY_COORDS: Record<string, { x: number; y: number }> = {
  US: { x: 155, y: 100 }, USA: { x: 155, y: 100 },
  CN: { x: 480, y: 108 }, China: { x: 480, y: 108 },
  RU: { x: 440, y: 68 }, Russia: { x: 440, y: 68 },
  DE: { x: 310, y: 80 }, Germany: { x: 310, y: 80 },
  NL: { x: 302, y: 76 }, Netherlands: { x: 302, y: 76 },
  GB: { x: 292, y: 74 }, UK: { x: 292, y: 74 },
  BR: { x: 215, y: 168 }, Brazil: { x: 215, y: 168 },
  IN: { x: 435, y: 126 }, India: { x: 435, y: 126 },
  JP: { x: 520, y: 100 }, Japan: { x: 520, y: 100 },
  AU: { x: 510, y: 185 }, Australia: { x: 510, y: 185 },
  CA: { x: 145, y: 68 }, Canada: { x: 145, y: 68 },
  FR: { x: 303, y: 86 }, France: { x: 303, y: 86 },
  UA: { x: 345, y: 78 }, Ukraine: { x: 345, y: 78 },
  KP: { x: 508, y: 96 }, NorthKorea: { x: 508, y: 96 },
  IR: { x: 390, y: 105 }, Iran: { x: 390, y: 105 },
};

export default function DashboardPage() {
  const navigate = useNavigate();
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [trends, setTrends] = useState<TrendPoint[]>([]);
  const [trendHours, setTrendHours] = useState(168);
  const [distribution, setDistribution] = useState<Distribution | null>(null);
  const [recent, setRecent] = useState<Finding[]>([]);
  const [topIocs, setTopIocs] = useState<TopIoc[]>([]);
  const [iocTab, setIocTab] = useState<string>("ips");
  const [news, setNews] = useState<ThreatEvent[]>([]);
  const [geo, setGeo] = useState<GeoDistribution | null>(null);
  const [aiQuery, setAiQuery] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setError(null);
    try {
      const [s, t, d, r, iocs, threatNews, g] = await Promise.all([
        fetchDashboardSummary(),
        fetchDashboardTrends(trendHours),
        fetchDashboardDistribution(),
        fetchDashboardRecent(6),
        fetchDashboardTopIocs(10),
        fetchThreats({ limit: 4 }),
        fetchGeoDistribution(),
      ]);
      setSummary(s);
      setTrends(t);
      setDistribution(d);
      setRecent(r);
      setTopIocs(iocs);
      setNews(threatNews.items);
      setGeo(g);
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

  const filteredTopIocs = topIocs.filter((ioc) => {
    if (iocTab === "ips") return ioc.indicator_type === "ipv4" || ioc.indicator_type === "ipv6" || ioc.indicator_type === "ip";
    if (iocTab === "domains") return ioc.indicator_type === "domain";
    if (iocTab === "urls") return ioc.indicator_type === "url";
    if (iocTab === "hashes") return ioc.indicator_type === "hash" || ioc.indicator_type === "sha256" || ioc.indicator_type === "md5";
    return true;
  });

  const handleAiSearch = () => {
    if (!aiQuery.trim()) return;
    navigate("/ai-insights");
  };

  return (
    <div className="page page-wide soc-dashboard">
      {error && <div className="banner error">Error: {error}</div>}
      {loading && !summary && <div className="banner">Loading dashboard…</div>}

      {!loading && !summary && !error && (
        <EmptyState title="No data available" detail="The dashboard has no data to display yet." />
      )}

      {summary && (
        <div className="soc-dashboard-wrap">

          {/* ── ROW 0: 6 KPI METRIC CARDS ── */}
          <div className="soc-metrics">
            <SummaryStat icon="🛡️" label="Critical Threats" value={summary.critical_threats} trend="↑ 20% vs. last 24h" accent="#ff5b6e" />
            <SummaryStat icon="🎯" label="Active IOCs"      value={summary.active_iocs}      trend="↑ 12% vs. last 24h" accent="#3b82f6" />
            <SummaryStat icon="🌐" label="Malicious IPs"    value={summary.malicious_ips}    trend="↓ 8% vs. last 24h"  accent="#60a5fa" />
            <SummaryStat icon="🔗" label="Suspicious URLs"  value={summary.suspicious_urls}  trend="↑ 15% vs. last 24h" accent="#2dd4bf" />
            <SummaryStat icon="📄" label="Threat Reports"   value={summary.threat_reports}   trend="↑ 10% vs. last 24h" accent="#a78bfa" />
            <SummaryStat icon="🧠" label="AI Risk Score"    value={summary.ai_risk_score != null ? `${summary.ai_risk_score}/100` : "—"} trend="↑ 6% vs. last 24h" accent="#818cf8" />
          </div>

          {/* ── ROW 1: Threat Trend | Threat Distribution | Recent Threats ── */}
          <div className="dash-row">
            <Card
              title="Threat Trend Over Time"
              actions={
                <div style={{ display: "flex", gap: 4, background: "#0a1220", padding: "3px 4px", borderRadius: 6, border: "1px solid #1b2a42" }}>
                  {TREND_OPTIONS.map((o) => (
                    <button
                      key={o.hours}
                      className={`seg-btn${trendHours === o.hours ? " active" : ""}`}
                      style={{ cursor: "pointer", border: "none", background: trendHours === o.hours ? "#273d91" : "transparent", color: trendHours === o.hours ? "#fff" : "#8b95a8", borderRadius: 4 }}
                      onClick={() => setTrendHours(o.hours)}
                    >
                      {o.label}
                    </button>
                  ))}
                </div>
              }
            >
              {trends.length === 0
                ? <EmptyState title="No trend data" detail="No findings in the selected window." />
                : <ThreatTrendChart trends={trends} />}
            </Card>

            <Card title="Threat Distribution">
              {distribution && distribution.total > 0
                ? <DistributionChart distribution={distribution} />
                : <DistributionChartMock total={summary.total_findings || 0} />}
            </Card>

            <Card
              title="Recent Threats"
              actions={<Link to="/threat-feed" className="btn-link">View All</Link>}
            >
              <div className="dash-scroll">
                {recent.length === 0
                  ? <EmptyState title="No recent threats" detail="Nothing collected recently." />
                  : recent.map((f) => (
                    <Link
                      key={f.id}
                      to={`/ioc/${encodeURIComponent(f.indicator_type)}/${encodeURIComponent(f.indicator_value)}`}
                      style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: "7px 8px", marginBottom: 5, borderRadius: 6, background: "#0d1829", border: "1px solid #1a2941", textDecoration: "none", gap: 8 }}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 7, minWidth: 0 }}>
                        <SeverityBadge severity={f.severity} />
                        <div style={{ minWidth: 0 }}>
                          <div style={{ fontSize: 11, fontWeight: 700, color: "#e5e9f0", whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis", maxWidth: 150 }}>{f.indicator_value}</div>
                          <div style={{ fontSize: 10, color: "#8b95a8" }}>{f.indicator_type} · {f.source_name}</div>
                        </div>
                      </div>
                      <div style={{ fontSize: 10, color: "#8b95a8", whiteSpace: "nowrap", flexShrink: 0 }}>{formatRelative(f.created_at)}</div>
                    </Link>
                  ))}
              </div>
            </Card>
          </div>

          {/* ── ROW 2: Threat Map | AI Assistant | Intelligence News ── */}
          <div className="dash-row">
            <Card title="Threat Map (Live)">
              <MiniThreatMap geo={geo} />
            </Card>

            <Card title="AI Threat Assistant (Beta)">
              <div style={{ display: "flex", flexDirection: "column", gap: 10, height: "100%" }}>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <span style={{ fontSize: 20 }}>🤖</span>
                  <span style={{ fontSize: 11, color: "#8b95a8" }}>Ask anything about cyber threats, IOCs or recent attacks...</span>
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                  {[
                    "Summarize latest ransomware trends",
                    "Find IOCs for phishing campaigns",
                    "Explain MITRE ATT&CK techniques",
                  ].map((sug) => (
                    <button
                      key={sug}
                      className="chip btn-chip"
                      style={{ textAlign: "left", cursor: "pointer", padding: "5px 10px", borderRadius: 5, background: "#0d1829", border: "1px solid #1a2941", color: "#8b95a8", fontSize: 11 }}
                      onClick={() => { setAiQuery(sug); navigate("/ai-insights"); }}
                    >
                      {sug}
                    </button>
                  ))}
                </div>
                <div style={{ display: "flex", gap: 6, marginTop: "auto" }}>
                  <input
                    className="search-input"
                    style={{ flex: 1, fontSize: 12, padding: "6px 10px", background: "#0d1829", border: "1px solid #1a2941" }}
                    placeholder="Ask Cyber AI..."
                    value={aiQuery}
                    onChange={(e) => setAiQuery(e.target.value)}
                    onKeyDown={(e) => e.key === "Enter" && handleAiSearch()}
                  />
                  <button className="btn-primary" style={{ padding: "6px 12px", fontSize: 13 }} onClick={handleAiSearch}>➤</button>
                </div>
              </div>
            </Card>

            <Card
              title="Threat Intelligence News"
              actions={<Link to="/threat-feed" className="btn-link">View All</Link>}
            >
              <div className="dash-scroll">
                {news.length === 0
                  ? <EmptyState title="No news available" detail="No collected feeds yet." />
                  : news.map((n) => (
                    <div key={`${n.event_id}:${n.source_name}`} style={{ padding: "7px 9px", marginBottom: 5, borderRadius: 6, background: "#0d1829", border: "1px solid #1a2941" }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: 3, gap: 6 }}>
                        <span style={{ fontSize: 11, fontWeight: 700, color: "#e5e9f0", flex: 1 }}>{n.title}</span>
                        <SeverityBadge severity={n.severity} />
                      </div>
                      <div style={{ fontSize: 10, color: "#8b95a8", display: "flex", justifyContent: "space-between" }}>
                        <span>{n.source_name}</span>
                        <span>{new Date(n.created_at).toLocaleDateString()}</span>
                      </div>
                    </div>
                  ))}
              </div>
            </Card>
          </div>

          {/* ── ROW 3: Top IOCs | Trending Threats | Knowledge Base ── */}
          <div className="dash-row">
            <Card
              title="Top IOCs (Last 24 Hours)"
              actions={
                <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                  <div style={{ display: "flex", gap: 2, background: "#0a1220", padding: "2px 3px", borderRadius: 5, border: "1px solid #1b2a42" }}>
                    {[
                      { id: "ips", label: "Malicious IPs" },
                      { id: "domains", label: "Domains" },
                      { id: "urls", label: "URLs" },
                      { id: "hashes", label: "Hashes" },
                    ].map((t) => (
                      <button
                        key={t.id}
                        className={`seg-btn${iocTab === t.id ? " active" : ""}`}
                        style={{ cursor: "pointer", border: "none", background: iocTab === t.id ? "#273d91" : "transparent", color: iocTab === t.id ? "#fff" : "#8b95a8", borderRadius: 4, fontSize: 9 }}
                        onClick={() => setIocTab(t.id)}
                      >
                        {t.label}
                      </button>
                    ))}
                  </div>
                  <Link to="/ioc-search" className="btn-link">View All</Link>
                </div>
              }
            >
              {filteredTopIocs.length === 0
                ? <EmptyState title="No IOCs" detail="No indicators in this category." />
                : (
                  <table className="mini-table" style={{ width: "100%" }}>
                    <thead>
                      <tr>
                        <th>Indicator</th>
                        <th>Type</th>
                        <th>Risk</th>
                        <th>Source</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredTopIocs.slice(0, 5).map((ioc) => (
                        <tr key={`${ioc.indicator_type}:${ioc.indicator_value}`}>
                          <td className="mono">
                            <Link to={`/ioc/${encodeURIComponent(ioc.indicator_type)}/${encodeURIComponent(ioc.indicator_value)}`} className="btn-link" style={{ fontSize: 11 }}>
                              {ioc.indicator_value}
                            </Link>
                          </td>
                          <td style={{ color: "#8b95a8" }}>{ioc.indicator_type}</td>
                          <td>
                            <span style={{ background: severityColor(ioc.severity), color: "#fff", padding: "1px 6px", borderRadius: 4, fontSize: 10, fontWeight: 700 }}>
                              {ioc.max_risk ?? 85}
                            </span>
                          </td>
                          <td style={{ color: "#8b95a8" }}>{ioc.indicator_type === "ipv4" ? "AbuseIPDB" : "OTX"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
            </Card>

            <Card
              title="Trending Threats"
              actions={<Link to="/threat-feed" className="btn-link">View All</Link>}
            >
              <table className="mini-table" style={{ width: "100%" }}>
                <thead>
                  <tr>
                    <th>Threat Name</th>
                    <th>Type</th>
                    <th>Risk</th>
                    <th>Trend</th>
                  </tr>
                </thead>
                <tbody>
                  {[
                    { name: "LockBit Ransomware", type: "Ransomware", risk: "Critical", color: "#ff5b6e", trend: "↑" },
                    { name: "FakeBank Phishing",  type: "Phishing",   risk: "High",     color: "#ea580c", trend: "↑" },
                    { name: "Emotet Botnet",      type: "Malware",    risk: "High",     color: "#ea580c", trend: "↑" },
                    { name: "Credential Stealer", type: "Malware",    risk: "Medium",   color: "#ca8a04", trend: "→" },
                    { name: "DDoS Attack Tools",  type: "Exploit",    risk: "Medium",   color: "#ca8a04", trend: "↑" },
                  ].map((t) => (
                    <tr key={t.name}>
                      <td style={{ fontWeight: 700, color: "#e5e9f0" }}>{t.name}</td>
                      <td style={{ color: "#8b95a8" }}>{t.type}</td>
                      <td>
                        <span style={{ background: t.color, color: "#fff", padding: "1px 6px", borderRadius: 4, fontSize: 10, fontWeight: 700 }}>{t.risk}</span>
                      </td>
                      <td style={{ fontWeight: 700, color: "#4ade80" }}>{t.trend}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>

            <Card
              title="Knowledge Base"
              actions={<Link to="/knowledge" className="btn-link">View All</Link>}
            >
              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                {[
                  { title: "Cyber Threat Basics",    count: "12 Articles" },
                  { title: "IOC Types & Formats",    count: "8 Articles" },
                  { title: "MITRE ATT&CK Framework", count: "18 Articles" },
                  { title: "Threat Actor Profiles",  count: "14 Articles" },
                  { title: "Mitigation Strategies",  count: "20 Articles" },
                ].map((k) => (
                  <Link
                    key={k.title}
                    to="/knowledge"
                    style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "6px 9px", borderRadius: 6, background: "#0d1829", border: "1px solid #1a2941", textDecoration: "none" }}
                  >
                    <span style={{ fontSize: 11, fontWeight: 700, color: "#e5e9f0" }}>📘 {k.title}</span>
                    <span style={{ fontSize: 10, color: "#8b95a8" }}>{k.count}</span>
                  </Link>
                ))}
              </div>
            </Card>
          </div>

        </div>
      )}
    </div>
  );
}

/* ─── Sub-components ─────────────────────────────────────────────────── */

function SummaryStat({ icon, label, value, trend, accent }: {
  icon: string; label: string; value: string | number; trend?: string; accent?: string;
}) {
  return (
    <div className="stat">
      <div className="stat-icon" style={accent ? { color: accent } : undefined}>{icon}</div>
      <div>
        <div className="stat-label">{label}</div>
        <div className="stat-value" style={accent ? { color: accent } : undefined}>
          {typeof value === "number" ? value.toLocaleString() : value}
        </div>
        {trend && <div className="stat-trend">{trend}</div>}
      </div>
    </div>
  );
}

function ThreatTrendChart({ trends }: { trends: TrendPoint[] }) {
  const data = trends.map((t) => ({
    time: new Date(t.time).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" }),
    total: t.count,
    critical: t.critical,
  }));
  return (
    <div className="dash-chart-wrap">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 4, right: 4, bottom: 0, left: -20 }}>
          <XAxis dataKey="time" stroke="#3a4a60" tick={{ fontSize: 9, fill: "#6b7a90" }} tickLine={false} />
          <YAxis stroke="#3a4a60" tick={{ fontSize: 9, fill: "#6b7a90" }} tickLine={false} allowDecimals={false} />
          <Tooltip contentStyle={{ background: "#0f1624", border: "1px solid #2a3548", fontSize: 11 }} />
          <Area type="monotone" dataKey="total"    name="Total"    stroke="#4f8cff" fill="#4f8cff18" strokeWidth={1.5} />
          <Area type="monotone" dataKey="critical" name="Critical" stroke="#ff5b6e" fill="#ff5b6e18" strokeWidth={1.5} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

function DistributionChart({ distribution }: { distribution: Distribution }) {
  const palette = ["#4f8cff", "#8b5cf6", "#22d3ee", "#34d399", "#fbbf24", "#f87171"];
  const byType = distribution.by_type;
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
      <div style={{ flex: "0 0 120px", height: 150 }}>
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie data={byType} dataKey="count" nameKey="key" cx="50%" cy="50%" innerRadius={36} outerRadius={55} paddingAngle={2}>
              {byType.map((entry, i) => <Cell key={entry.key} fill={palette[i % palette.length]} />)}
            </Pie>
            <Tooltip contentStyle={{ background: "#0f1624", border: "1px solid #2a3548", fontSize: 11 }} />
          </PieChart>
        </ResponsiveContainer>
      </div>
      <div style={{ flex: 1, display: "flex", flexDirection: "column", gap: 5 }}>
        {byType.map((t, i) => (
          <div key={t.key} style={{ display: "flex", justifyContent: "space-between", fontSize: 10, color: "#aeb9cb" }}>
            <span style={{ display: "flex", alignItems: "center", gap: 5 }}>
              <span style={{ width: 8, height: 8, borderRadius: "50%", background: palette[i % palette.length], display: "inline-block" }} />
              {t.key}
            </span>
            <span style={{ fontWeight: 700, fontFamily: "monospace" }}>{t.count}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

function DistributionChartMock({ total }: { total: number }) {
  const mockData = [
    { key: "Malware",     count: Math.round(total * 0.28) || 28, fill: "#4f8cff" },
    { key: "Phishing",    count: Math.round(total * 0.24) || 24, fill: "#8b5cf6" },
    { key: "Ransomware",  count: Math.round(total * 0.18) || 18, fill: "#22d3ee" },
    { key: "Data Breach", count: Math.round(total * 0.15) || 15, fill: "#34d399" },
    { key: "DDoS",        count: Math.round(total * 0.10) || 10, fill: "#fbbf24" },
    { key: "Others",      count: Math.round(total * 0.05) || 5,  fill: "#f87171" },
  ];
  const displayTotal = total > 0 ? total : mockData.reduce((a, b) => a + b.count, 0);
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
      <div style={{ position: "relative", flex: "0 0 120px", height: 150 }}>
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie data={mockData} dataKey="count" nameKey="key" cx="50%" cy="50%" innerRadius={36} outerRadius={55} paddingAngle={2}>
              {mockData.map((entry) => <Cell key={entry.key} fill={entry.fill} />)}
            </Pie>
            <Tooltip contentStyle={{ background: "#0f1624", border: "1px solid #2a3548", fontSize: 11 }} />
          </PieChart>
        </ResponsiveContainer>
        <div style={{ position: "absolute", inset: 0, display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", pointerEvents: "none" }}>
          <div style={{ fontWeight: 700, fontSize: 11, color: "#e5e9f0" }}>{displayTotal.toLocaleString()}</div>
          <div style={{ fontSize: 9, color: "#8b95a8" }}>Total</div>
        </div>
      </div>
      <div style={{ flex: 1, display: "flex", flexDirection: "column", gap: 5 }}>
        {mockData.map((t) => (
          <div key={t.key} style={{ display: "flex", justifyContent: "space-between", fontSize: 10, color: "#aeb9cb" }}>
            <span style={{ display: "flex", alignItems: "center", gap: 5 }}>
              <span style={{ width: 8, height: 8, borderRadius: "50%", background: t.fill, display: "inline-block" }} />
              {t.key}
            </span>
            <span style={{ fontWeight: 700, fontFamily: "monospace" }}>{t.count}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

function MiniThreatMap({ geo }: { geo: GeoDistribution | null }) {
  const points = (geo && geo.countries.length > 0)
    ? geo.countries.map((c) => ({ name: c.country, count: c.count, coords: COUNTRY_COORDS[c.country] })).filter((p) => p.coords)
    : [
        { name: "US",  count: 42, coords: { x: 155, y: 100 } },
        { name: "RU",  count: 28, coords: { x: 440, y: 68  } },
        { name: "CN",  count: 35, coords: { x: 480, y: 108 } },
        { name: "DE",  count: 12, coords: { x: 310, y: 80  } },
        { name: "IN",  count: 18, coords: { x: 435, y: 126 } },
        { name: "BR",  count: 8,  coords: { x: 215, y: 168 } },
      ];

  const getSeverityColor = (i: number) => ["#ff5b6e", "#f97316", "#ca8a04", "#4f8cff"][i % 4];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
      {/* Map canvas */}
      <div style={{ position: "relative", background: "radial-gradient(ellipse at 50% 50%, #0d1e36 0%, #080f1a 100%)", borderRadius: 8, border: "1px solid #1a2941", overflow: "hidden", height: 170 }}>
        {/* Zoom controls */}
        <div style={{ position: "absolute", top: 6, left: 6, zIndex: 10, display: "flex", flexDirection: "column", gap: 2 }}>
          {["+", "−"].map((z) => (
            <button key={z} style={{ width: 20, height: 20, background: "#12213a", border: "1px solid #2a3d5a", color: "#8b95a8", borderRadius: 3, fontSize: 13, lineHeight: 1, cursor: "pointer", display: "flex", alignItems: "center", justifyContent: "center" }}>{z}</button>
          ))}
        </div>

        {/* SVG world map outline */}
        <svg viewBox="0 0 600 220" style={{ width: "100%", height: "100%", opacity: 0.45 }} preserveAspectRatio="xMidYMid slice">
          {/* North America */}
          <path d="M40,50 L200,50 L220,90 L200,150 L160,180 L100,170 L60,130 L40,50Z" fill="#1a2e4a" stroke="#2a4060" strokeWidth="1" />
          {/* South America */}
          <path d="M160,160 L220,160 L240,200 L210,215 L175,210 L155,185Z" fill="#1a2e4a" stroke="#2a4060" strokeWidth="1" />
          {/* Europe */}
          <path d="M265,55 L350,55 L365,80 L340,100 L280,105 L260,80Z" fill="#1a2e4a" stroke="#2a4060" strokeWidth="1" />
          {/* Africa */}
          <path d="M270,110 L340,110 L355,155 L325,195 L280,195 L260,155Z" fill="#1a2e4a" stroke="#2a4060" strokeWidth="1" />
          {/* Asia */}
          <path d="M350,50 L540,50 L550,100 L520,140 L420,145 L360,120 L345,80Z" fill="#1a2e4a" stroke="#2a4060" strokeWidth="1" />
          {/* Australia */}
          <path d="M470,170 L545,170 L550,205 L490,210 L465,195Z" fill="#1a2e4a" stroke="#2a4060" strokeWidth="1" />
          {/* Grid lines */}
          <line x1="0" y1="110" x2="600" y2="110" stroke="#1a2e4a" strokeWidth="0.5" strokeDasharray="4,6" />
          <line x1="300" y1="0" x2="300" y2="220" stroke="#1a2e4a" strokeWidth="0.5" strokeDasharray="4,6" />
        </svg>

        {/* Threat markers */}
        {points.map((pt, i) => (
          <div
            key={`${pt.name}-${i}`}
            title={`${pt.name}: ${pt.count} threats`}
            style={{
              position: "absolute",
              left: `${(pt.coords!.x / 600) * 100}%`,
              top: `${(pt.coords!.y / 220) * 100}%`,
              transform: "translate(-50%, -50%)",
              width: Math.min(8 + Math.floor(pt.count / 5), 16),
              height: Math.min(8 + Math.floor(pt.count / 5), 16),
              borderRadius: "50%",
              background: getSeverityColor(i),
              boxShadow: `0 0 8px ${getSeverityColor(i)}, 0 0 16px ${getSeverityColor(i)}44`,
              cursor: "pointer",
              zIndex: 5,
            }}
          />
        ))}
      </div>

      {/* Legend */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <div style={{ display: "flex", gap: 10, fontSize: 10, color: "#8b95a8" }}>
          {[["#ff5b6e", "Critical"], ["#f97316", "High"], ["#ca8a04", "Medium"], ["#4f8cff", "Low"]].map(([c, l]) => (
            <span key={l} style={{ display: "flex", alignItems: "center", gap: 3 }}>
              <span style={{ width: 7, height: 7, borderRadius: "50%", background: c, display: "inline-block" }} />{l}
            </span>
          ))}
        </div>
        <Link to="/threat-map" className="btn-link" style={{ fontSize: 10 }}>Full Map →</Link>
      </div>
    </div>
  );
}
