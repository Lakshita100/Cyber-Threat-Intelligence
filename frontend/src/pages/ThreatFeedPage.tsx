import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  ThreatEvent,
  fetchThreats,
  formatRelative,
  formatTime,
} from "../api";
import { Card } from "../components/Card";
import EmptyState from "../components/EmptyState";
import { PageHeader } from "../components/PageHeader";
import { SeverityBadge } from "../components/Badges";

export default function ThreatFeedPage() {
  const [events, setEvents] = useState<ThreatEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const page = await fetchThreats({ limit: 50 });
      setEvents(page.items);
      setTotal(page.count);
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load threat feed");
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
        title="Threat Feed"
        subtitle={total > 0 ? `${total} grouped threat events from real findings` : "Grouped by event + source"}
      />

      {error && <div className="banner error">Error: {error}</div>}
      {loading && <div className="banner">Loading threat feed…</div>}

      {!loading && events.length === 0 && !error && (
        <EmptyState title="No threat events" detail="No findings have been collected yet." />
      )}

      <div className="feed-list">
        {events.map((evt) => (
          <Card key={`${evt.event_id}:${evt.source_name}`} className="feed-item">
            <div className="feed-row">
              <div className="feed-main">
                <div className="feed-title">
                  {evt.title}
                  <SeverityBadge severity={evt.severity} />
                </div>
                {evt.description && <div className="feed-desc">{evt.description}</div>}
                <div className="feed-meta">
                  <span className="mono">{evt.event_id}</span>
                  <span className="muted">·</span>
                  <span>{evt.source_name}</span>
                  <span className="muted">·</span>
                  <span>{evt.indicator_count} indicators</span>
                </div>
              </div>
              <div className="feed-side">
                <div className="muted">{formatRelative(evt.created_at)}</div>
                <Link
                  className="btn-link"
                  to={`/threat-feed?event=${encodeURIComponent(evt.event_id)}`}
                  title={formatTime(evt.created_at)}
                >
                  View
                </Link>
              </div>
            </div>
          </Card>
        ))}
      </div>
    </div>
  );
}