import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Alert, fetchAlerts, fetchUnresolvedAlerts, updateAlertStatus } from "../api";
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

  return (
    <div className="page page-wide">
      <PageHeader
        title="Alert Center"
        subtitle={
          total > 0
            ? `${total} alert(s) · ${unresolved} unresolved (derived from critical/high findings)`
            : "Derived from critical/high findings"
        }
      />

      {error && <div className="banner error">Error: {error}</div>}
      {loading && <div className="banner">Loading alerts…</div>}

      <form className="feed-filters" onSubmit={(e) => e.preventDefault()}>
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
                <th>Alert</th>
                <th>Indicator</th>
                <th>Source</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Created</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {alerts.map((alert) => (
                <tr key={alert.id}>
                  <td>
                    {alert.title}
                    {alert.reason && <div className="muted" style={{ fontSize: 11 }}>{alert.reason}</div>}
                  </td>
                  <td className="mono">
                    {alert.indicator_value}
                    <span className="muted"> ({alert.indicator_type})</span>
                  </td>
                  <td>{alert.source_name}</td>
                  <td>
                    <SeverityBadge severity={alert.severity} />
                  </td>
                  <td>
                    <StatusBadge status={alert.status} />
                  </td>
                  <td className="muted">{new Date(alert.created_at).toLocaleString()}</td>
                  <td>
                    <Link
                      className="btn-link"
                      to={`/ioc/${encodeURIComponent(alert.indicator_type)}/${encodeURIComponent(alert.indicator_value)}`}
                    >
                      Investigate
                    </Link>
                    {alert.status === "NEW" && (
                      <button className="btn-link" onClick={() => void onStatus(alert.id, "ACKNOWLEDGED")}>
                        Acknowledge
                      </button>
                    )}
                    {alert.status !== "RESOLVED" && (
                      <button className="btn-link" onClick={() => void onStatus(alert.id, "RESOLVED")}>
                        Resolve
                      </button>
                    )}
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