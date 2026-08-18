import { FormEvent, useCallback, useEffect, useState } from "react";
import {
  ThreatEvent,
  fetchThreat,
  fetchThreats,
  formatRelative,
  formatTime,
} from "../api";
import { Card } from "../components/Card";
import EmptyState from "../components/EmptyState";
import { PageHeader } from "../components/PageHeader";
import { SeverityBadge } from "../components/Badges";

const PAGE_SIZE = 20;

const SEVERITIES = ["", "critical", "high", "medium", "low"];

interface Filters {
  severity: string;
  source_type: string;
  q: string;
  offset: number;
}

export default function ThreatFeedPage() {
  const [events, setEvents] = useState<ThreatEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [filters, setFilters] = useState<Filters>({ severity: "", source_type: "", q: "", offset: 0 });
  const [selected, setSelected] = useState<ThreatEvent | null>(null);

  const load = useCallback(async (f: Filters) => {
    setLoading(true);
    setError(null);
    try {
      const page = await fetchThreats({
        severity: f.severity || undefined,
        source_type: f.source_type || undefined,
        limit: PAGE_SIZE,
        offset: f.offset,
      });
      let items = page.items;
      if (f.q.trim()) {
        const needle = f.q.trim().toLowerCase();
        items = items.filter(
          (evt) =>
            evt.title.toLowerCase().includes(needle) ||
            evt.event_id.toLowerCase().includes(needle) ||
            evt.source_name.toLowerCase().includes(needle) ||
            (evt.indicators ?? []).some((i) => i.indicator_value.toLowerCase().includes(needle)),
        );
      }
      setEvents(items);
      setTotal(page.count);
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load threat feed");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load(filters);
  }, [filters, load]);

  const onSearch = useCallback((e: FormEvent) => {
    e.preventDefault();
    setFilters((f) => ({ ...f, offset: 0 }));
  }, []);

  const openDetail = useCallback(
    async (eventId: string, sourceName: string) => {
      setError(null);
      try {
        setSelected(await fetchThreat(eventId, sourceName));
      } catch (e) {
        setError(e instanceof Error ? e.message : "failed to load threat detail");
      }
    },
    [],
  );

  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const page = Math.floor(filters.offset / PAGE_SIZE);

  return (
    <div className="page page-wide">
      <PageHeader
        title="Threat Feed"
        subtitle={total > 0 ? `${total} grouped threat events from real findings` : "Grouped by event + source"}
      />

      {error && <div className="banner error">Error: {error}</div>}

      <form className="feed-filters" onSubmit={onSearch}>
        <input
          className="search-input"
          placeholder="Filter by title, event, source, IOC…"
          value={filters.q}
          onChange={(e) => setFilters((f) => ({ ...f, q: e.target.value, offset: 0 }))}
        />
        <select
          value={filters.severity}
          onChange={(e) => setFilters((f) => ({ ...f, severity: e.target.value, offset: 0 }))}
          aria-label="Severity filter"
        >
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>
              {s ? `severity: ${s}` : "all severities"}
            </option>
          ))}
        </select>
        <select
          value={filters.source_type}
          onChange={(e) => setFilters((f) => ({ ...f, source_type: e.target.value, offset: 0 }))}
          aria-label="Source type filter"
        >
          {["", "darknet", "news", "threat-database", "clearweb", "darknet-forum", "rss", "otx"].map((s) => (
            <option key={s} value={s}>
              {s ? `source: ${s}` : "all sources"}
            </option>
          ))}
        </select>
      </form>

      {loading && <div className="banner">Loading threat feed…</div>}

      {!loading && events.length === 0 && !error && (
        <EmptyState title="No threat events" detail="No findings match the current filters." />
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
                  {evt.source_url && (
                    <a className="muted src-url" href={evt.source_url} target="_blank" rel="noreferrer">
                      source
                    </a>
                  )}
                </div>
                {evt.indicators && evt.indicators.length > 0 && (
                  <div className="feed-iocs">
                    {evt.indicators.slice(0, 5).map((i) => (
                      <span key={i.id} className="chip mono">
                        {i.indicator_type}:{i.indicator_value}
                      </span>
                    ))}
                    {evt.indicator_count > 5 && <span className="chip">+{evt.indicator_count - 5} more</span>}
                  </div>
                )}
              </div>
              <div className="feed-side">
                <div className="muted">{formatRelative(evt.created_at)}</div>
                <button className="btn-link" onClick={() => void openDetail(evt.event_id, evt.source_name)}>
                  Detail →
                </button>
              </div>
            </div>
          </Card>
        ))}
      </div>

      {pages > 1 && (
        <div className="pagination">
          <button disabled={page === 0} onClick={() => setFilters((f) => ({ ...f, offset: (page - 1) * PAGE_SIZE }))}>
            ‹ Prev
          </button>
          <span>
            {page + 1} / {pages}
          </span>
          <button
            disabled={page >= pages - 1}
            onClick={() => setFilters((f) => ({ ...f, offset: (page + 1) * PAGE_SIZE }))}
          >
            Next ›
          </button>
        </div>
      )}

      {selected && <ThreatDetail event={selected} onClose={() => setSelected(null)} />}
    </div>
  );
}

function ThreatDetail({ event, onClose }: { event: ThreatEvent; onClose: () => void }) {
  return (
    <div className="overlay" onClick={onClose}>
      <aside className="drawer" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Threat detail">
        <header className="drawer-header">
          <div>
            <h2>{event.title}</h2>
            <span className="drawer-sub">
              {event.event_id} · {event.source_name} · {formatTime(event.created_at)}
            </span>
          </div>
          <button className="close-btn" onClick={onClose} aria-label="Close">
            ×
          </button>
        </header>

        <div className="drawer-body">
          <div className="detail-grid">
            <div className="detail-field">
              <span className="detail-label">Severity</span>
              <SeverityBadge severity={event.severity} />
            </div>
            <div className="detail-field">
              <span className="detail-label">Indicators</span>
              <span className="mono">{event.indicator_count}</span>
            </div>
            <div className="detail-field">
              <span className="detail-label">Source</span>
              <span>{event.source_name}</span>
            </div>
            <div className="detail-field">
              <span className="detail-label">Source type</span>
              <span>{event.source_type}</span>
            </div>
            {event.record_id && (
              <div className="detail-field">
                <span className="detail-label">Record id</span>
                <span className="mono">{event.record_id}</span>
              </div>
            )}
            {event.source_url && (
              <div className="detail-field">
                <span className="detail-label">URL</span>
                <a className="src-url" href={event.source_url} target="_blank" rel="noreferrer">
                  {event.source_url}
                </a>
              </div>
            )}
          </div>

          {event.description && (
            <section className="detail-section">
              <h3>Description</h3>
              <p className="cve-description">{event.description}</p>
            </section>
          )}

          <section className="detail-section">
            <h3>Extracted IOCs</h3>
            {event.indicators && event.indicators.length > 0 ? (
              <table className="findings-table">
                <thead>
                  <tr>
                    <th>Type</th>
                    <th>Indicator</th>
                    <th>Severity</th>
                    <th>Risk</th>
                    <th>Confidence</th>
                  </tr>
                </thead>
                <tbody>
                  {event.indicators.map((i) => (
                    <tr key={i.id}>
                      <td className="mono">{i.indicator_type}</td>
                      <td className="mono">{i.indicator_value}</td>
                      <td>
                        <SeverityBadge severity={i.severity} />
                      </td>
                      <td className="mono">{Math.round(i.risk_score * 100)}/100</td>
                      <td className="mono">{Math.round(i.confidence * 100)}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <EmptyState title="No IOCs" detail="No indicators extracted from this event." />
            )}
          </section>
        </div>
      </aside>
    </div>
  );
}