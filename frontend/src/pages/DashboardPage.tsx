import { useCallback, useEffect, useState } from "react";
import {
  Area,
  AreaChart,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  DashboardSummary,
  TopIoc,
  TrendPoint,
  fetchDashboardSummary,
  fetchDashboardTopIocs,
  fetchDashboardTrends,
  formatRelative,
  formatTime,
} from "../api";
import { Card } from "../components/Card";
import EmptyState from "../components/EmptyState";
import { PageHeader } from "../components/PageHeader";
import { SeverityBadge } from "../components/Badges";

const REFRESH_MS = 15_000;
const TREND_HOURS = 168;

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

export default function DashboardPage() {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [trends, setTrends] = useState<TrendPoint[]>([]);
  const [topIocs, setTopIocs] = useState<TopIoc[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setError(null);
    try {
      const [s, t, iocs] = await Promise.all([
        fetchDashboardSummary(),
        fetchDashboardTrends(TREND_HOURS),
        fetchDashboardTopIocs(10),
      ]);
      setSummary(s);
      setTrends(t);
      setTopIocs(iocs);
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load dashboard");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), REFRESH_MS);
    return () => clearInterval(timer);
  }, [load]);

  return (
    <div className="page">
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

      {!loading && summary && (
        <>
          <div className="stats-grid">
            <SummaryStat label="Total findings" value={summary.total_findings} />
            <SummaryStat
              label="Critical threats"
              value={summary.critical_threats}
              accent={summary.critical_threats > 0 ? "#dc2626" : undefined}
            />
            <SummaryStat label="Active IOCs" value={summary.active_iocs} />
            <SummaryStat label="Malicious IPs" value={summary.malicious_ips} />
            <SummaryStat label="Suspicious URLs" value={summary.suspicious_urls} />
            <SummaryStat label="Threat events" value={summary.threat_reports} />
            <SummaryStat
              label="Max risk"
              value={summary.ai_risk_score_max != null ? `${summary.ai_risk_score_max}/100` : "n/a"}
            />
          </div>

          <div className="dash-grid">
            <Card title="Threat activity (7d)" className="span-2">
              {trends.length === 0 ? (
                <EmptyState title="No trend data" detail="No findings in the last 7 days." />
              ) : (
                <ThreatTrendChart trends={trends} />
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
          </div>
        </>
      )}

      {!loading && !summary && !error && (
        <EmptyState title="No data available" detail="The dashboard has no data to display yet." />
      )}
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
    <ResponsiveContainer width="100%" height={260}>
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