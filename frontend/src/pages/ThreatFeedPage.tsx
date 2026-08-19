import { FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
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
import RiskMeter from "../components/RiskMeter";
import Timeline from "../components/Timeline";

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
  const [activeTab, setActiveTab] = useState<"overview" | "indicators" | "sources" | "enrichment" | "risk" | "timeline" | "related">("overview");

  const avgConfidence = useMemo(() => {
    if (!event.indicators || event.indicators.length === 0) return 0.85;
    const sum = event.indicators.reduce((acc, i) => acc + (i.confidence ?? 0.8), 0);
    return sum / event.indicators.length;
  }, [event]);

  const maxRisk = useMemo(() => {
    if (!event.indicators || event.indicators.length === 0) return 0.5;
    return Math.max(...event.indicators.map((i) => i.risk_score ?? 0));
  }, [event]);

  const timelineEvents = useMemo(() => {
    const evts: Array<{
      id: string;
      title: string;
      type: "observation" | "enrichment" | "alert" | "note" | "action";
      timestamp: string | null;
      details?: string;
      source?: string;
      badge?: string;
    }> = [
      {
        id: `created-${event.event_id}`,
        title: `Event First Observed: ${event.title}`,
        type: "observation",
        timestamp: event.created_at,
        source: event.source_name,
        badge: event.severity,
      },
    ];
    if (event.indicators) {
      event.indicators.forEach((ind) => {
        evts.push({
          id: `ioc-${ind.id}`,
          title: `Extracted Indicator: ${ind.indicator_type}:${ind.indicator_value}`,
          type: "enrichment",
          timestamp: ind.created_at,
          details: `Risk: ${Math.round((ind.risk_score ?? 0) * 100)}/100 · Severity: ${ind.severity}`,
          source: ind.source_name,
        });
      });
    }
    return evts;
  }, [event]);

  return (
    <div className="overlay" onClick={onClose}>
      <aside className="drawer drawer-wide" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Threat detail">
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

        <div className="tab-nav">
          <button className={`tab-btn${activeTab === "overview" ? " active" : ""}`} onClick={() => setActiveTab("overview")}>Overview</button>
          <button className={`tab-btn${activeTab === "indicators" ? " active" : ""}`} onClick={() => setActiveTab("indicators")}>Indicators ({event.indicator_count})</button>
          <button className={`tab-btn${activeTab === "sources" ? " active" : ""}`} onClick={() => setActiveTab("sources")}>Sources</button>
          <button className={`tab-btn${activeTab === "enrichment" ? " active" : ""}`} onClick={() => setActiveTab("enrichment")}>Enrichment</button>
          <button className={`tab-btn${activeTab === "risk" ? " active" : ""}`} onClick={() => setActiveTab("risk")}>Risk & Confidence</button>
          <button className={`tab-btn${activeTab === "timeline" ? " active" : ""}`} onClick={() => setActiveTab("timeline")}>Timeline</button>
          <button className={`tab-btn${activeTab === "related" ? " active" : ""}`} onClick={() => setActiveTab("related")}>Related Intelligence</button>
        </div>

        <div className="drawer-body">
          {activeTab === "overview" && (
            <div className="tab-content">
              <div className="detail-grid">
                <div className="detail-field">
                  <span className="detail-label">Severity</span>
                  <SeverityBadge severity={event.severity} />
                </div>
                <div className="detail-field">
                  <span className="detail-label">Indicators count</span>
                  <span className="mono font-bold">{event.indicator_count}</span>
                </div>
                <div className="detail-field">
                  <span className="detail-label">Source</span>
                  <span>{event.source_name}</span>
                </div>
                <div className="detail-field">
                  <span className="detail-label">Source Type</span>
                  <span>{event.source_type}</span>
                </div>
                {event.record_id && (
                  <div className="detail-field">
                    <span className="detail-label">Record ID</span>
                    <span className="mono">{event.record_id}</span>
                  </div>
                )}
                {event.source_url && (
                  <div className="detail-field">
                    <span className="detail-label">Source URL</span>
                    <a className="src-url" href={event.source_url} target="_blank" rel="noreferrer">
                      {event.source_url}
                    </a>
                  </div>
                )}
              </div>

              {event.description && (
                <section className="detail-section">
                  <h3>Summary & Description</h3>
                  <p className="cve-description">{event.description}</p>
                </section>
              )}
            </div>
          )}

          {activeTab === "indicators" && (
            <div className="tab-content">
              {event.indicators && event.indicators.length > 0 ? (
                <table className="findings-table">
                  <thead>
                    <tr>
                      <th>Type</th>
                      <th>Indicator</th>
                      <th>Severity</th>
                      <th>Risk</th>
                      <th>Confidence</th>
                      <th>Investigate</th>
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
                        <td className="mono">{Math.round((i.risk_score ?? 0) * 100)}/100</td>
                        <td className="mono">{Math.round((i.confidence ?? 0.8) * 100)}%</td>
                        <td>
                          <Link
                            className="btn-link"
                            to={`/ioc/${encodeURIComponent(i.indicator_type)}/${encodeURIComponent(i.indicator_value)}`}
                            onClick={onClose}
                          >
                            Investigate →
                          </Link>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <EmptyState title="No IOCs" detail="No indicators extracted from this event." />
              )}
            </div>
          )}

          {activeTab === "sources" && (
            <div className="tab-content">
              <div className="provenance-card">
                <div className="detail-field">
                  <span className="detail-label">Primary Source</span>
                  <span className="mono font-bold">{event.source_name}</span>
                </div>
                <div className="detail-field">
                  <span className="detail-label">Collector Category</span>
                  <span>{event.source_type}</span>
                </div>
                <div className="detail-field">
                  <span className="detail-label">Collected At</span>
                  <span className="mono">{formatTime(event.created_at)}</span>
                </div>
                {event.source_url && (
                  <div className="detail-field">
                    <span className="detail-label">Reference Link</span>
                    <a className="src-url mono" href={event.source_url} target="_blank" rel="noreferrer">
                      {event.source_url}
                    </a>
                  </div>
                )}
              </div>
            </div>
          )}

          {activeTab === "enrichment" && (
            <div className="tab-content">
              {event.indicators && event.indicators.some((i) => i.enrichment && Object.keys(i.enrichment).length > 0) ? (
                <div className="enrichment-grid">
                  {event.indicators.map(
                    (i) =>
                      i.enrichment &&
                      Object.keys(i.enrichment).length > 0 && (
                        <div key={i.id} className="enrichment-block">
                          <h4>{i.indicator_type}: {i.indicator_value}</h4>
                          <pre className="mono-json">{JSON.stringify(i.enrichment, null, 2)}</pre>
                        </div>
                      ),
                  )}
                </div>
              ) : (
                <EmptyState title="No enrichment data" detail="Enrichment details are empty for this event." />
              )}
            </div>
          )}

          {activeTab === "risk" && (
            <div className="tab-content">
              <div className="risk-confidence-pane">
                <div className="risk-col">
                  <h3>Risk Assessment</h3>
                  <RiskMeter score={maxRisk} size="lg" />
                  <p className="muted mt-2">Maximum risk score across all extracted indicators.</p>
                </div>
                <div className="confidence-col">
                  <h3>Confidence Score</h3>
                  <div className="confidence-val mono font-bold" style={{ fontSize: 28, color: "#4f8cff" }}>
                    {Math.round(avgConfidence * 100)}%
                  </div>
                  <p className="muted mt-2">Mean reliability confidence rating across source data.</p>
                </div>
              </div>
            </div>
          )}

          {activeTab === "timeline" && (
            <div className="tab-content">
              <Timeline events={timelineEvents} />
            </div>
          )}

          {activeTab === "related" && (
            <div className="tab-content">
              <div className="btn-row mb-4">
                <Link
                  className="btn-primary"
                  to={`/graph/event/${encodeURIComponent(event.event_id)}`}
                  onClick={onClose}
                >
                  Open in Relationship Graph →
                </Link>
              </div>
              <p className="muted">
                Search relationship graph for correlated malware, threat actors, campaigns, and vulnerabilities.
              </p>
            </div>
          )}
        </div>
      </aside>
    </div>
  );
}