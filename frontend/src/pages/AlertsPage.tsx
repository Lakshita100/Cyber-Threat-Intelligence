import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Alert, fetchAlerts, fetchUnresolvedAlerts, updateAlertStatus } from "../api";
import { PageHeader } from "../components/PageHeader";
import { SeverityBadge, StatusBadge } from "../components/Badges";
import EmptyState from "../components/EmptyState";

export default function AlertsPage() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [total, setTotal] = useState(0);
  const [unresolved, setUnresolved] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const [page, count] = await Promise.all([fetchAlerts({ limit: 100 }), fetchUnresolvedAlerts()]);
      setAlerts(page.items);
      setTotal(page.count);
      setUnresolved(count.count);
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load alerts");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const onStatus = useCallback(
    async (id: number, status: string) => {
      setError(null);
      try {
        await updateAlertStatus(id, status);
        await load();
      } catch (e) {
        setError(e instanceof Error ? e.message : "failed to update alert");
      }
    },
    [load],
  );

  return (
    <div className="page">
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
                  <td>{alert.title}</td>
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