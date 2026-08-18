import { useCallback, useEffect, useState } from "react";
import { CollectorInfo, fetchCollectors } from "../api";
import { Card } from "../components/Card";
import { PageHeader } from "../components/PageHeader";
import EmptyState from "../components/EmptyState";

export default function SettingsPage() {
  const [collectors, setCollectors] = useState<CollectorInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      setCollectors(await fetchCollectors());
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load collector status");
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
        title="Settings"
        subtitle="Collector configuration and platform status (read-only)"
      />

      {error && <div className="banner error">Error: {error}</div>}
      {loading && <div className="banner">Loading settings…</div>}

      <Card title="Collectors" className="span-2">
        {!loading && collectors.length === 0 && (
          <EmptyState title="No collectors" detail="No collector configuration found." />
        )}
        <div className="collector-grid">
          {collectors.map((c) => (
            <div key={c.name} className="collector-item">
              <div className="collector-head">
                <span className="mono">{c.name}</span>
                <span className={`chip ${c.enabled ? "chip-ok" : ""}`}>
                  {c.enabled ? "enabled" : "disabled"}
                </span>
              </div>
              <div className="muted">{c.source_type}</div>
              {(c.feed_url || c.feed_urls?.length) && (
                <div className="collector-url mono">
                  {c.feed_url ??
                    (c.feed_urls && c.feed_urls.length > 0 ? c.feed_urls.join(", ") : "no feeds configured")}
                </div>
              )}
              {c.schedule_interval_seconds != null && (
                <div className="muted">interval: {c.schedule_interval_seconds}s</div>
              )}
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}