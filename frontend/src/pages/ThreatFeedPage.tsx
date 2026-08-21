import { FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  ThreatEvent,
  ThreatStory,
  ThreatStoryDetail,
  ThreatStoryEntity,
  ThreatStorySummary,
  GraphStory,
  InvestigationDetail,
  ThreatFeedStatistics,
  fetchThreat,
  fetchThreatFeed,
  fetchThreatStory,
  fetchGraphStories,
  fetchInvestigationsV2,
  formatRelative,
  formatTime,
} from "../api";
import { Card } from "../components/Card";
import EmptyState from "../components/EmptyState";
import { PageHeader } from "../components/PageHeader";
import { SeverityBadge } from "../components/Badges";
import RiskMeter, { getRiskColor, getRiskLabel } from "../components/RiskMeter";
import Timeline from "../components/Timeline";

const PAGE_SIZE = 20;

const SEVERITIES = ["", "critical", "high", "medium", "low"];

const SOURCE_TYPES = ["", "darknet", "news", "threat-database", "clearweb", "darknet-forum", "rss", "otx"];

interface Filters {
  severity: string;
  source_type: string;
  q: string;
  offset: number;
}

export default function ThreatFeedPage() {
  const [events, setEvents] = useState<ThreatEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [stories, setStories] = useState<ThreatStory[]>([]);
  const [graphStories, setGraphStories] = useState<GraphStory[]>([]);
  const [investigations, setInvestigations] = useState<InvestigationDetail[]>([]);
  const [storyTotal, setStoryTotal] = useState(0);
  const [graphStoryTotal, setGraphStoryTotal] = useState(0);
  const [stats, setStats] = useState<ThreatFeedStatistics | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [filters, setFilters] = useState<Filters>({ severity: "", source_type: "", q: "", offset: 0 });
  const [selected, setSelected] = useState<ThreatEvent | null>(null);

  const load = useCallback(async (f: Filters) => {
    setLoading(true);
    setError(null);
    try {
      const response = await fetchThreatFeed({
        severity: f.severity || undefined,
        source_type: f.source_type || undefined,
        limit: PAGE_SIZE,
        offset: f.offset,
        story_limit: 20,
      });
      let items = response.events.items;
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
      setTotal(response.events.count);
      setStories(response.stories.items);
      setStoryTotal(response.stories.count);
      setStats(response.statistics);

      // Also fetch graph-derived stories and investigations
      try {
        const [graphRes, invRes] = await Promise.all([
          fetchGraphStories(20),
          fetchInvestigationsV2(20),
        ]);
        setGraphStories(graphRes.stories);
        setGraphStoryTotal(graphRes.total);
        setInvestigations(invRes.items);
      } catch {
        // Degrade gracefully
      }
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

  const lastUpdatedRelative = stats?.last_updated ? formatRelative(stats.last_updated) : "—";

  // Merge stories: prefer PG stories, then investigations, then graph stories
  const hasPgStories = stories.length > 0;
  const hasInvestigations = investigations.length > 0;
  const displayStories = hasPgStories ? stories : [];
  const displayInvestigations = !hasPgStories ? investigations : [];
  const displayGraphStories = !hasPgStories && !hasInvestigations ? graphStories : [];

  return (
    <div className="page page-wide">
      <PageHeader
        title="Threat Feed"
        subtitle="Live threat intelligence correlated from collected OSINT findings"
      />

      {error && <div className="banner error">Error: {error}</div>}

      {/* ── Statistics Header ── */}
      <div className="tf-stats">
        <div className="tf-stat-card">
          <span className="tf-stat-value mono font-bold">{stats?.total_events ?? (loading ? "—" : 0)}</span>
          <span className="tf-stat-label">threat events</span>
        </div>
        <div className="tf-stat-card">
          <span className="tf-stat-value mono font-bold">{hasPgStories ? storyTotal : graphStoryTotal}</span>
          <span className="tf-stat-label">{hasPgStories ? "correlated stories" : "graph-derived stories"}</span>
        </div>
        <div className="tf-stat-card">
          <span className="tf-stat-value mono font-bold" style={{ color: "#ea580c" }}>
            {stats?.critical_high_count ?? (loading ? "—" : 0)}
          </span>
          <span className="tf-stat-label">high/critical</span>
        </div>
        <div className="tf-stat-card tf-stat-time">
          <span className="tf-stat-label">Last updated</span>
          <span className="mono" style={{ color: "#94a3b8", fontSize: 12 }}>{lastUpdatedRelative}</span>
        </div>
      </div>

      {/* ── Filter / Search Bar ── */}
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
          {SOURCE_TYPES.map((s) => (
            <option key={s} value={s}>
              {s ? `source: ${s}` : "all sources"}
            </option>
          ))}
        </select>
      </form>

      {loading && (
        <>
          <div className="tf-skeleton-section">
            <div className="tf-skeleton-title" />
            <div className="tf-skeleton-card" />
            <div className="tf-skeleton-card" />
          </div>
        </>
      )}

      {/* ── Correlated Threat Stories ── */}
      {!loading && (displayStories.length > 0 || displayInvestigations.length > 0 || displayGraphStories.length > 0) && (
        <section className="tf-section">
          <div className="tf-section-header">
            <h2 className="tf-section-title">Correlated Threat Investigations</h2>
            <span className="muted" style={{ fontSize: 12 }}>
              {displayInvestigations.length > 0
                ? `${displayInvestigations.length} investigation(s) derived from Neo4j graph`
                : displayStories.length > 0
                  ? `${storyTotal} stor${storyTotal === 1 ? "y" : "ies"} auto-correlated from ${total} events`
                  : `${graphStoryTotal} stor${graphStoryTotal === 1 ? "y" : "ies"} derived from graph clusters`}
            </span>
          </div>
          <div className="tf-stories-list">
            {displayInvestigations.map((inv) => (
              <InvestigationCard key={inv.id} investigation={inv} />
            ))}
            {displayStories.map((story) => (
              <StoryCard key={story.id} story={story} />
            ))}
            {displayGraphStories.map((story) => (
              <GraphStoryCard key={story.id} story={story} />
            ))}
          </div>
        </section>
      )}

      {!loading && displayStories.length === 0 && displayInvestigations.length === 0 && displayGraphStories.length === 0 && total > 0 && (
        <section className="tf-section">
          <div className="tf-section-header">
            <h2 className="tf-section-title">Correlated Threat Stories</h2>
          </div>
          <div className="tf-empty-stories">
            <span className="muted">No correlated threat stories detected yet.</span>
            <span className="muted" style={{ fontSize: 12 }}>
              Stories will appear automatically when sufficient evidence is correlated across findings.
            </span>
          </div>
        </section>
      )}

      {/* ── Raw Threat Events ── */}
      <section className="tf-section">
        <div className="tf-section-header">
          <h2 className="tf-section-title">Raw Threat Events</h2>
          <span className="muted" style={{ fontSize: 12 }}>
            Underlying findings contributing to the correlated intelligence above
          </span>
        </div>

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
      </section>

      {selected && <ThreatDetail event={selected} onClose={() => setSelected(null)} />}
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════════════════════
   Story Card – expandable correlated threat story
   ═══════════════════════════════════════════════════════════════════════════ */

function StoryCard({ story }: { story: ThreatStory }) {
  const [expanded, setExpanded] = useState(false);
  const [detail, setDetail] = useState<ThreatStoryDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const riskNum = story.overall_risk ?? 0;
  const riskColor = getRiskColor(riskNum);
  const riskLabel = getRiskLabel(riskNum);
  const confNum = story.overall_confidence ?? 0;

  const loadDetail = useCallback(async () => {
    if (detail || detailLoading) return;
    setDetailLoading(true);
    setDetailError(null);
    try {
      const [d] = await Promise.all([fetchThreatStory(story.id)]);
      setDetail(d);
    } catch (e) {
      setDetailError(e instanceof Error ? e.message : "failed to load story detail");
    } finally {
      setDetailLoading(false);
    }
  }, [story.id, detail, detailLoading]);

  const toggle = useCallback(() => {
    const next = !expanded;
    setExpanded(next);
    if (next && !detail && !detailLoading) {
      void loadDetail();
    }
  }, [expanded, detail, detailLoading, loadDetail]);

  const entityTypes = useMemo(() => {
    if (!detail) return [];
    const byType: Record<string, number> = {};
    for (const e of detail.entities) {
      byType[e.indicator_type] = (byType[e.indicator_type] || 0) + 1;
    }
    return Object.entries(byType).map(([type, count]) => `${count} ${type}`);
  }, [detail]);

  const cveEntities = useMemo(() => {
    if (!detail) return [];
    return detail.entities.filter((e: ThreatStoryEntity) => e.indicator_type === "cve");
  }, [detail]);

  const sourceNames = useMemo(() => {
    if (!detail) return [];
    const sources = new Set<string>();
    for (const f of detail.findings) {
      if (f.source_name) sources.add(f.source_name);
    }
    return [...sources];
  }, [detail]);

  return (
    <div className={`tf-story-card ${expanded ? "expanded" : ""}`}>
      <div className="tf-story-header" onClick={toggle}>
        <div className="tf-story-header-top">
          <div className="tf-story-badges">
            <span className="tf-story-badge-label">CORRELATED THREAT STORY</span>
            <span className="tf-story-risk-badge" style={{ borderColor: riskColor, color: riskColor }}>
              {riskLabel}
            </span>
          </div>
          <span className="tf-story-expand-icon">{expanded ? "▲" : "▼"}</span>
        </div>

        <h3 className="tf-story-title">{story.title}</h3>

        <div className="tf-story-metrics">
          <div className="tf-story-metric">
            <span className="tf-story-metric-val mono" style={{ color: riskColor }}>
              {riskNum}
            </span>
            <span className="tf-story-metric-label">Risk</span>
          </div>
          <div className="tf-story-metric">
            <span className="tf-story-metric-val mono" style={{ color: "#34d399" }}>
              {confNum}%
            </span>
            <span className="tf-story-metric-label">Confidence</span>
          </div>
          <div className="tf-story-metric">
            <span className="tf-story-metric-val mono">{story.finding_count}</span>
            <span className="tf-story-metric-label">Indicators</span>
          </div>
          <div className="tf-story-metric">
            <span className="tf-story-metric-val mono">{story.entity_count}</span>
            <span className="tf-story-metric-label">Entities</span>
          </div>
          <div className="tf-story-metric">
            <span className="tf-story-metric-val mono">{story.source_count}</span>
            <span className="tf-story-metric-label">Sources</span>
          </div>
          {cveEntities.length > 0 && (
            <div className="tf-story-metric">
              <span className="tf-story-metric-val mono" style={{ color: "#f87171" }}>
                {cveEntities.length}
              </span>
              <span className="tf-story-metric-label">CVEs</span>
            </div>
          )}
        </div>

        <div className="tf-story-time">
          <span className="muted">{formatRelative(story.last_seen)}</span>
          {story.first_seen && story.last_seen && story.first_seen !== story.last_seen && (
            <span className="muted"> · window: {formatTime(story.first_seen)} → {formatTime(story.last_seen)}</span>
          )}
        </div>
      </div>

      {expanded && (
        <div className="tf-story-body">
          {detailLoading && <div className="banner">Loading story evidence…</div>}
          {detailError && <div className="banner error">Error: {detailError}</div>}

          {detail && (
            <>
              {/* Summary */}
              <div className="tf-story-summary">
                <p style={{ color: "#c8d2e4", lineHeight: 1.5, margin: 0 }}>{detail.summary.text}</p>
              </div>

              {/* Evidence chips */}
              <div className="tf-story-evidence-chips">
                {entityTypes.map((et: string) => (
                  <span key={et} className="chip">{et}</span>
                ))}
                {cveEntities.map((cve: ThreatStoryEntity) => (
                  <span key={cve.indicator_value} className="chip chip-cve mono">{cve.indicator_value}</span>
                ))}
              </div>

              {/* Why this is a story */}
              {detail.confidence_explanation.reasons.length > 0 && (
                <div className="tf-story-why">
                  <h4 className="tf-story-subtitle">Why this is a story</h4>
                  <ul className="tf-story-reasons">
                    {detail.confidence_explanation.reasons.map((r: string, i: number) => (
                      <li key={i}>✓ {r}</li>
                    ))}
                  </ul>
                  <div className="tf-story-confidence-line">
                    <span className="muted" style={{ fontSize: 12 }}>
                      Confidence: {detail.confidence_explanation.confidence_score}/100 ·
                      {detail.confidence_explanation.independent_sources} independent source(s) ·
                      {detail.confidence_explanation.confirmed_relationships} confirmed relationship(s)
                    </span>
                  </div>
                </div>
              )}

              {/* Confirmed / Potential evidence */}
              {detail.summary.confirmed.length > 0 && (
                <div className="tf-story-section">
                  <h4 className="tf-story-subtitle">Confirmed Evidence</h4>
                  <ul className="tf-story-confirmed">
                    {detail.summary.confirmed.map((c: ThreatStorySummary["confirmed"][number], i: number) => (
                      <li key={i}>
                        <span className="tf-evidence-badge confirmed">CONFIRMED</span>
                        <span>{c.statement}</span>
                        {c.source && <span className="muted"> — {c.source}</span>}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {detail.summary.potential.length > 0 && (
                <div className="tf-story-section">
                  <h4 className="tf-story-subtitle">Potential / Inferred Relationships</h4>
                  <ul className="tf-story-potential">
                    {detail.summary.potential.map((c: ThreatStorySummary["potential"][number], i: number) => (
                      <li key={i}>
                        <span className="tf-evidence-badge potential">POTENTIAL</span>
                        <span>{c.statement}</span>
                        {c.source && <span className="muted"> — {c.source}</span>}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {/* Risk breakdown */}
              <div className="tf-story-section">
                <h4 className="tf-story-subtitle">Risk Assessment</h4>
                <div className="tf-story-risk-detail">
                  <RiskMeter score={detail.risk_explanation.final_risk} size="md" />
                  <div className="tf-story-risk-breakdown">
                    <span className="muted text-xs">Base: {detail.risk_explanation.base_risk}</span>
                    <span className="muted text-xs">+ Multi-source: {detail.risk_explanation.multi_source_bonus}</span>
                    <span className="muted text-xs">+ Correlation: {detail.risk_explanation.correlation_bonus}</span>
                    <span className="muted text-xs">+ Recency: {detail.risk_explanation.recency_bonus}</span>
                  </div>
                </div>
              </div>

              {/* Sources */}
              {sourceNames.length > 0 && (
                <div className="tf-story-section">
                  <h4 className="tf-story-subtitle">Sources</h4>
                  <div className="tf-story-sources">
                    {sourceNames.map((s) => (
                      <span key={s} className="chip">{s}</span>
                    ))}
                  </div>
                </div>
              )}

              {/* Links */}
              <div className="tf-story-actions">
                <Link to={`/threat-stories/${story.id}`} className="btn-link">
                  Open full story workspace →
                </Link>
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════════════════════
   GraphStory Card – expandable threat story derived from Neo4j clusters
   ═══════════════════════════════════════════════════════════════════════════ */

function GraphStoryCard({ story }: { story: GraphStory }) {
  const [expanded, setExpanded] = useState(false);

  const riskNum = story.risk_score ?? 0;
  const riskColor = getRiskColor(riskNum / 100);
  const riskLabel = getRiskLabel(riskNum / 100);
  const confNum = story.confidence_score ?? 0;

  const indicatorTypes = useMemo(() => {
    const byType: Record<string, number> = {};
    for (const i of story.indicators) {
      byType[i.type] = (byType[i.type] || 0) + 1;
    }
    return Object.entries(byType).map(([type, count]) => `${count} ${type}`);
  }, [story.indicators]);

  const timelineEvents = useMemo(() => {
    return story.timeline.map((t) => ({
      id: t.event_id,
      title: `Event: ${t.event_id}`,
      type: "observation" as const,
      timestamp: t.collected_at,
      source: t.source_name,
      badge: t.severity,
    }));
  }, [story.timeline]);

  return (
    <div className={`tf-story-card ${expanded ? "expanded" : ""}`}>
      <div className="tf-story-header" onClick={() => setExpanded(!expanded)}>
        <div className="tf-story-header-top">
          <div className="tf-story-badges">
            <span className="tf-story-badge-label">GRAPH-DERIVED STORY</span>
            <span className="tf-story-risk-badge" style={{ borderColor: riskColor, color: riskColor }}>
              {riskLabel}
            </span>
            {story.cve_count > 0 && (
              <span className="tf-story-risk-badge" style={{ borderColor: "#f87171", color: "#f87171" }}>
                {story.cve_count} CVE{story.cve_count !== 1 ? "s" : ""}
              </span>
            )}
          </div>
          <span className="tf-story-expand-icon">{expanded ? "▲" : "▼"}</span>
        </div>

        <h3 className="tf-story-title">{story.title}</h3>

        <div className="tf-story-metrics">
          <div className="tf-story-metric">
            <span className="tf-story-metric-val mono" style={{ color: riskColor }}>
              {riskNum}
            </span>
            <span className="tf-story-metric-label">Risk</span>
          </div>
          <div className="tf-story-metric">
            <span className="tf-story-metric-val mono" style={{ color: "#34d399" }}>
              {confNum}%
            </span>
            <span className="tf-story-metric-label">Confidence</span>
          </div>
          <div className="tf-story-metric">
            <span className="tf-story-metric-val mono">{story.event_count}</span>
            <span className="tf-story-metric-label">Events</span>
          </div>
          <div className="tf-story-metric">
            <span className="tf-story-metric-val mono">{story.indicator_count}</span>
            <span className="tf-story-metric-label">Indicators</span>
          </div>
          <div className="tf-story-metric">
            <span className="tf-story-metric-val mono">{story.source_count}</span>
            <span className="tf-story-metric-label">Sources</span>
          </div>
        </div>

        <div className="tf-story-time">
          <span className="muted">{formatRelative(story.last_seen)}</span>
          {story.first_seen && story.last_seen && story.first_seen !== story.last_seen && (
            <span className="muted"> · window: {formatTime(story.first_seen)} → {formatTime(story.last_seen)}</span>
          )}
        </div>
      </div>

      {expanded && (
        <div className="tf-story-body">
          {/* Correlation Reasons */}
          {story.correlation_reasons.length > 0 && (
            <div className="tf-story-why">
              <h4 className="tf-story-subtitle">Why this is a story</h4>
              <ul className="tf-story-reasons">
                {story.correlation_reasons.map((r, i) => (
                  <li key={i}>✓ {r}</li>
                ))}
              </ul>
              <div className="tf-story-confidence-line">
                <span className="muted" style={{ fontSize: 12 }}>
                  Data source: Neo4j graph · Generated {formatTime(story.first_seen)}
                </span>
              </div>
            </div>
          )}

          {/* Evidence Matrix: Indicators */}
          {story.indicators.length > 0 && (
            <div className="tf-story-section">
              <h4 className="tf-story-subtitle">Indicators ({story.indicators.length})</h4>
              <div className="tf-story-evidence-chips">
                {indicatorTypes.map((et) => (
                  <span key={et} className="chip">{et}</span>
                ))}
              </div>
              <table className="findings-table" style={{ marginTop: 8 }}>
                <thead>
                  <tr>
                    <th>Type</th>
                    <th>Value</th>
                    <th>Risk</th>
                    <th>Severity</th>
                    <th>Seen</th>
                  </tr>
                </thead>
                <tbody>
                  {story.indicators.slice(0, 10).map((ind) => (
                    <tr key={ind.value}>
                      <td className="mono">{ind.type}</td>
                      <td className="mono">{ind.value.length > 40 ? ind.value.slice(0, 40) + "…" : ind.value}</td>
                      <td className="mono" style={{ color: getRiskColor(ind.risk ?? 0) }}>
                        {Math.round((ind.risk ?? 0) * 100)}
                      </td>
                      <td>
                        <SeverityBadge severity={ind.severity ?? "low"} />
                      </td>
                      <td className="muted">{formatRelative(ind.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {story.indicators.length > 10 && (
                <span className="muted" style={{ fontSize: 12 }}>+{story.indicators.length - 10} more indicators</span>
              )}
            </div>
          )}

          {/* NVD Section: CVEs */}
          {story.cves.length > 0 && (
            <div className="tf-story-section">
              <h4 className="tf-story-subtitle">Vulnerabilities ({story.cves.length})</h4>
              <div className="tf-story-cves">
                {story.cves.map((cve) => (
                  <Card key={cve.cve_id} className="feed-item">
                    <div className="feed-row">
                      <div className="feed-main">
                        <div className="feed-title">
                          <span className="mono" style={{ color: "#f87171", fontWeight: 700 }}>{cve.cve_id}</span>
                          <span className="tf-story-risk-badge" style={{ borderColor: getRiskColor((cve.cvss ?? 0) / 10), color: getRiskColor((cve.cvss ?? 0) / 10) }}>
                            CVSS {cve.cvss?.toFixed(1) ?? "—"}
                          </span>
                        </div>
                        {cve.description && (
                          <div className="feed-desc" style={{ marginTop: 4 }}>{cve.description.slice(0, 200)}{cve.description.length > 200 ? "…" : ""}</div>
                        )}
                      </div>
                    </div>
                  </Card>
                ))}
              </div>
            </div>
          )}

          {/* ATT&CK Techniques */}
          {story.techniques.length > 0 && (
            <div className="tf-story-section">
              <h4 className="tf-story-subtitle">ATT&CK Techniques ({story.techniques.length})</h4>
              <div className="tf-story-techniques">
                {story.techniques.map((t) => (
                  <div key={t.technique_id} className="tf-story-technique">
                    <span className="mono" style={{ color: "#818cf8", fontWeight: 600 }}>{t.technique_id}</span>
                    <span>{t.name}</span>
                    <span className="muted" style={{ fontSize: 12 }}>({t.indicators.length} indicator{t.indicators.length !== 1 ? "s" : ""})</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Sources */}
          {story.sources.length > 0 && (
            <div className="tf-story-section">
              <h4 className="tf-story-subtitle">Sources ({story.sources.length})</h4>
              <div className="tf-story-sources">
                {story.sources.map((s) => (
                  <div key={s.name} className="tf-story-source-item">
                    <span className="chip">{s.name}</span>
                    <span className="muted" style={{ fontSize: 12 }}>
                      {s.type} · {s.event_count} event{s.event_count !== 1 ? "s" : ""}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Evidence Timeline */}
          {timelineEvents.length > 0 && (
            <div className="tf-story-section">
              <h4 className="tf-story-subtitle">Evidence Timeline</h4>
              <Timeline events={timelineEvents} />
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════════════════════
   Investigation Card – Neo4j-derived investigation from new API
   ═══════════════════════════════════════════════════════════════════════════ */

function InvestigationCard({ investigation }: { investigation: InvestigationDetail }) {
  const riskNum = investigation.overall_risk ?? 0;
  const riskColor = getRiskColor(riskNum / 100);
  const riskLabel = getRiskLabel(riskNum / 100);
  const confNum = investigation.overall_confidence ?? 0;

  const indicatorTypes = useMemo(() => {
    const byType: Record<string, number> = {};
    for (const e of investigation.entities) {
      byType[e.indicator_type] = (byType[e.indicator_type] || 0) + 1;
    }
    return Object.entries(byType).map(([type, count]) => `${count} ${type}`);
  }, [investigation.entities]);

  return (
    <Link to={`/investigation/${investigation.id}`} className="tf-story-card-link">
      <div className="tf-story-card">
        <div className="tf-story-header">
          <div className="tf-story-header-top">
            <div className="tf-story-badges">
              <span className="tf-story-badge-label">INVESTIGATION</span>
              <span className="tf-story-risk-badge" style={{ borderColor: riskColor, color: riskColor }}>
                {riskLabel}
              </span>
              {investigation.cve_count > 0 && (
                <span className="tf-story-risk-badge" style={{ borderColor: "#f87171", color: "#f87171" }}>
                  {investigation.cve_count} CVE{investigation.cve_count !== 1 ? "s" : ""}
                </span>
              )}
            </div>
            <span className="tf-story-expand-icon">\u2192</span>
          </div>

          <h3 className="tf-story-title">{investigation.title}</h3>

          <div className="tf-story-metrics">
            <div className="tf-story-metric">
              <span className="tf-story-metric-val mono" style={{ color: riskColor }}>{riskNum}</span>
              <span className="tf-story-metric-label">Risk</span>
            </div>
            <div className="tf-story-metric">
              <span className="tf-story-metric-val mono" style={{ color: "#34d399" }}>{confNum}%</span>
              <span className="tf-story-metric-label">Confidence</span>
            </div>
            <div className="tf-story-metric">
              <span className="tf-story-metric-val mono">{investigation.event_count}</span>
              <span className="tf-story-metric-label">Events</span>
            </div>
            <div className="tf-story-metric">
              <span className="tf-story-metric-val mono">{investigation.indicator_count}</span>
              <span className="tf-story-metric-label">Indicators</span>
            </div>
            <div className="tf-story-metric">
              <span className="tf-story-metric-val mono">{investigation.source_count}</span>
              <span className="tf-story-metric-label">Sources</span>
            </div>
          </div>

          <div className="tf-story-evidence-chips">
            {indicatorTypes.map((et) => (
              <span key={et} className="chip">{et}</span>
            ))}
          </div>

          {investigation.correlation.reasons.length > 0 && (
            <div className="tf-story-why" style={{ marginTop: 8 }}>
              <ul className="tf-story-reasons">
                {investigation.correlation.reasons.slice(0, 3).map((r, i) => (
                  <li key={i}>\u2713 {r}</li>
                ))}
              </ul>
            </div>
          )}

          <div className="tf-story-time">
            <span className="muted">{formatRelative(investigation.last_seen)}</span>
            {investigation.first_seen && investigation.last_seen && investigation.first_seen !== investigation.last_seen && (
              <span className="muted"> \u00b7 window: {formatTime(investigation.first_seen)} \u2192 {formatTime(investigation.last_seen)}</span>
            )}
          </div>
        </div>
      </div>
    </Link>
  );
}

/* ═══════════════════════════════════════════════════════════════════════════
   Threat Detail \u2013 existing drawer for individual events
   ═══════════════════════════════════════════════════════════════════════════ */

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
