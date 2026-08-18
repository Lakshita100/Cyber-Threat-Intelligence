import { useCallback, useEffect, useState } from "react";
import { CollectorInfo, DataSource, fetchCollectors, fetchDataSources } from "../api";
import { Card } from "../components/Card";
import { PageHeader } from "../components/PageHeader";
import EmptyState from "../components/EmptyState";

export default function SettingsPage() {
  const [collectors, setCollectors] = useState<CollectorInfo[]>([]);
  const [sources, setSources] = useState<DataSource[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const [c, s] = await Promise.all([fetchCollectors(), fetchDataSources()]);
      setCollectors(c);
      setSources(s);
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load settings");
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
        title="Settings"
        subtitle="Data sources, collector status and platform configuration (read-only)"
      />

      {error && <div className="banner error">Error: {error}</div>}
      {loading && <div className="banner">Loading settings…</div>}

      <Card title="Data sources (source registry)" className="span-2">
        {!loading && sources.length === 0 && (
          <EmptyState title="No data sources" detail="The source registry is empty. Add sources via the collector configuration." />
        )}
        {sources.length > 0 && (
          <div className="collector-grid">
            {sources.map((s) => (
              <div key={s.id} className="collector-item">
                <div className="collector-head">
                  <span className="mono">{s.name}</span>
                  <span className={`chip ${s.status === "ACTIVE" ? "chip-ok" : ""}`}>{s.status}</span>
                </div>
                <div className="muted">{s.source_type ?? "unknown type"}</div>
                {s.url && <div className="collector-url mono">{s.url}</div>}
                {s.last_seen_at && <div className="muted">last seen: {new Date(s.last_seen_at).toLocaleString()}</div>}
              </div>
            ))}
          </div>
        )}
      </Card>

      <Card title="Collectors (configuration)" className="span-2">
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