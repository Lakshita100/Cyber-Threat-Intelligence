import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Alert, createCase, fetchAlerts, fetchUnresolvedAlerts, updateAlertStatus } from "../api";
import { PageHeader } from "../components/PageHeader";
import { SeverityBadge, StatusBadge } from "../components/Badges";
import EmptyState from "../components/EmptyState";

const SEVERITIES = ["", "critical", "high", "medium", "low"];
const STATUSES = ["", "NEW", "ACKNOWLEDGED", "RESOLVED"];

interface Filters {
  severity: string;
  status: string;
  q: string;
}

export default function AlertsPage() {
  const navigate = useNavigate();
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [total, setTotal] = useState(0);
  const [unresolved, setUnresolved] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [filters, setFilters] = useState<Filters>({ severity: "", status: "", q: "" });

  const load = useCallback(async (f: Filters) => {
    setError(null);
    try {
      const [page, count] = await Promise.all([
        fetchAlerts({ severity: f.severity || undefined, status: f.status || undefined, limit: 200 }),
        fetchUnresolvedAlerts(),
      ]);
      let items = page.items;
      if (f.q.trim()) {
        const needle = f.q.trim().toLowerCase();
        items = items.filter(
          (a) =>
            a.title.toLowerCase().includes(needle) ||
            a.indicator_value.toLowerCase().includes(needle) ||
            a.source_name.toLowerCase().includes(needle) ||
            a.reason.toLowerCase().includes(needle),
        );
      }
      setAlerts(items);
      setTotal(page.count);
      setUnresolved(count.count);
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load alerts");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load(filters);
  }, [filters, load]);

  const onStatus = useCallback(
    async (id: number, status: string) => {
      setError(null);
      try {
        await updateAlertStatus(id, status);
        await load(filters);
      } catch (e) {
        setError(e instanceof Error ? e.message : "failed to update alert");
      }
    },
    [load, filters],
  );

  const onCreateCaseFromAlert = useCallback(
    async (alert: Alert) => {
      try {
        await createCase(`Case for Alert #${alert.id}: ${alert.title}`, `Alert trigger reason: ${alert.reason}`);
        navigate("/cases");
      } catch (e) {
        setError(e instanceof Error ? e.message : "failed to create case");
      }
    },
    [navigate],
  );

  const countsBySev = alerts.reduce(
    (acc, a) => {
      acc[a.severity] = (acc[a.severity] || 0) + 1;
      return acc;
    },
    { critical: 0, high: 0, medium: 0, low: 0 } as Record<string, number>,
  );

  return (
    <div className="page page-wide">
      <PageHeader
        title="SOC Alert Console"
        subtitle={
          total > 0
            ? `${total} total alert(s) · ${unresolved} unresolved (derived from critical/high findings)`
            : "Derived from critical/high findings"
        }
      />

      {error && <div className="banner error">Error: {error}</div>}
      {loading && <div className="banner">Loading alerts…</div>}

      {/* TOP SUMMARY STAT CARDS */}
      <div className="stats-grid small mb-4">
        <div className="stat">
          <div className="stat-label">Critical Alerts</div>
          <div className="stat-value" style={{ color: "#ff5b6e" }}>{countsBySev.critical}</div>
        </div>
        <div className="stat">
          <div className="stat-label">High Alerts</div>
          <div className="stat-value" style={{ color: "#ff8c42" }}>{countsBySev.high}</div>
        </div>
        <div className="stat">
          <div className="stat-label">Medium Alerts</div>
          <div className="stat-value" style={{ color: "#f59e0b" }}>{countsBySev.medium}</div>
        </div>
        <div className="stat">
          <div className="stat-label">Low Alerts</div>
          <div className="stat-value" style={{ color: "#3b82f6" }}>{countsBySev.low}</div>
        </div>
        <div className="stat">
          <div className="stat-label">Unresolved</div>
          <div className="stat-value accent">{unresolved}</div>
        </div>
      </div>

      <form className="feed-filters mb-4" onSubmit={(e) => e.preventDefault()}>
        <input
          className="search-input"
          placeholder="Filter by title, IOC, source, reason…"
          value={filters.q}
          onChange={(e) => setFilters((f) => ({ ...f, q: e.target.value }))}
        />
        <select
          value={filters.severity}
          onChange={(e) => setFilters((f) => ({ ...f, severity: e.target.value }))}
          aria-label="Severity filter"
        >
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>
              {s ? `severity: ${s}` : "all severities"}
            </option>
          ))}
        </select>
        <select
          value={filters.status}
          onChange={(e) => setFilters((f) => ({ ...f, status: e.target.value }))}
          aria-label="Status filter"
        >
          {STATUSES.map((s) => (
            <option key={s} value={s}>
              {s ? `status: ${s}` : "all statuses"}
            </option>
          ))}
        </select>
      </form>

      {!loading && alerts.length === 0 && (
        <EmptyState
          title="No alerts"
          detail="No critical/high findings detected. Alerts appear automatically when they arrive."
        />
      )}

      {alerts.length > 0 && (
        <div className="table-wrap">
          <table className="findings-table">
            <thead>
              <tr>
                <th>Alert Title</th>
                <th>Indicator</th>
                <th>Source</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Created</th>
                <th>Analyst Actions</th>
              </tr>
            </thead>
            <tbody>
              {alerts.map((alert) => (
                <tr key={alert.id}>
                  <td>
                    <div className="font-bold">{alert.title}</div>
                    {alert.reason && <div className="muted text-xs">{alert.reason}</div>}
                  </td>
                  <td className="mono">
                    {alert.indicator_value}
                    <span className="muted text-xs block">{alert.indicator_type}</span>
                  </td>
                  <td>{alert.source_name}</td>
                  <td>
                    <SeverityBadge severity={alert.severity} />
                  </td>
                  <td>
                    <StatusBadge status={alert.status} />
                  </td>
                  <td className="muted text-xs">{new Date(alert.created_at).toLocaleString()}</td>
                  <td>
                    <div className="btn-row flex-wrap">
                      <Link
                        className="btn-link text-xs"
                        to={`/ioc/${encodeURIComponent(alert.indicator_type)}/${encodeURIComponent(alert.indicator_value)}`}
                      >
                        Investigate IOC
                      </Link>
                      {alert.status === "NEW" && (
                        <button className="btn-link text-xs" onClick={() => void onStatus(alert.id, "ACKNOWLEDGED")}>
                          Acknowledge
                        </button>
                      )}
                      {alert.status !== "RESOLVED" && (
                        <button className="btn-link text-xs" onClick={() => void onStatus(alert.id, "RESOLVED")}>
                          Resolve
                        </button>
                      )}
                      <button className="btn-link text-xs" onClick={() => void onCreateCaseFromAlert(alert)}>
                        Create Case
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}