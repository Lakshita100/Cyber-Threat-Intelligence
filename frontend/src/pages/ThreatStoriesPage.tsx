import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ThreatStory, fetchThreatStories } from "../api";
import { Card } from "../components/Card";
import EmptyState from "../components/EmptyState";
import { PageHeader } from "../components/PageHeader";
import { getRiskColor } from "../components/RiskMeter";

const LIMIT = 25;

const DEFAULT_FILTERS = {
  search: "",
  status: "",
  minRisk: "",
  maxRisk: "",
  source: "",
};

export default function ThreatStoriesPage() {
  const [items, setItems] = useState<ThreatStory[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [draft, setDraft] = useState(DEFAULT_FILTERS);
  const [filters, setFilters] = useState(DEFAULT_FILTERS);

  const load = useCallback(async () => {
    setError(null);
    try {
      const page = await fetchThreatStories({
        limit: LIMIT,
        offset,
        search: filters.search.trim() || undefined,
        status: filters.status || undefined,
        min_risk: filters.minRisk ? Number(filters.minRisk) : undefined,
        max_risk: filters.maxRisk ? Number(filters.maxRisk) : undefined,
        source: filters.source.trim() || undefined,
      });
      setItems(page.items);
      setTotal(page.count);
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load threat stories");
    } finally {
      setLoading(false);
    }
  }, [offset, filters]);

  useEffect(() => {
    void load();
  }, [load]);

  const applyFilters = () => {
    setOffset(0);
    setFilters(draft);
  };

  const pages = Math.max(1, Math.ceil(total / LIMIT));
  const page = Math.floor(offset / LIMIT) + 1;

  return (
    <div className="page page-wide">
      <PageHeader
        title="Threat Stories"
        subtitle="Evidence-backed investigations correlating findings into explainable Threat DNA"
      />

      {error && <div className="banner error">Error: {error}</div>}
      {loading && items.length === 0 && <div className="banner">Loading threat stories…</div>}

      <Card
        title={`Threat Stories (${total})`}
        actions={
          <Link to="/threat-stories/active" className="btn-link">
            Dashboard section →
          </Link>
        }
      >
        <div className="story-filters">
          <input
            className="search-input"
            placeholder="Search title…"
            value={draft.search}
            onChange={(e) => setDraft({ ...draft, search: e.target.value })}
          />
          <select
            className="search-input"
            value={draft.status}
            onChange={(e) => setDraft({ ...draft, status: e.target.value })}
          >
            <option value="">Any status</option>
            <option value="ACTIVE">Active</option>
            <option value="CLOSED">Closed</option>
          </select>
          <input
            className="search-input"
            placeholder="Min risk (0-100)"
            inputMode="numeric"
            value={draft.minRisk}
            onChange={(e) => setDraft({ ...draft, minRisk: e.target.value })}
          />
          <input
            className="search-input"
            placeholder="Max risk (0-100)"
            inputMode="numeric"
            value={draft.maxRisk}
            onChange={(e) => setDraft({ ...draft, maxRisk: e.target.value })}
          />
          <input
            className="search-input"
            placeholder="Source"
            value={draft.source}
            onChange={(e) => setDraft({ ...draft, source: e.target.value })}
          />
          <button className="btn-primary" onClick={applyFilters}>
            Apply
          </button>
        </div>

        {!loading && items.length === 0 && (
          <EmptyState
            title="No threat stories yet"
            detail="Stories are built automatically as findings are correlated. Reconcile existing findings to backfill."
          />
        )}

        {items.length > 0 && (
          <table className="mini-table story-table">
            <thead>
              <tr>
                <th>Title</th>
                <th>Status</th>
                <th>Risk</th>
                <th>Confidence</th>
                <th>Findings</th>
                <th>Entities</th>
                <th>Sources</th>
                <th>Last Seen</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {items.map((story) => (
                <tr key={story.id}>
                  <td>
                    <Link to={`/threat-stories/${story.id}`} className="btn-link mono">
                      {story.title}
                    </Link>
                  </td>
                  <td>
                    <span className={`status-badge story-status-${(story.status || "ACTIVE").toLowerCase()}`}>
                      {story.status}
                    </span>
                  </td>
                  <td>
                    {story.overall_risk != null ? (
                      <span className="mono font-bold" style={{ color: getRiskColor(story.overall_risk) }}>
                        {story.overall_risk}
                      </span>
                    ) : (
                      <span className="muted">—</span>
                    )}
                  </td>
                  <td className="muted">{story.overall_confidence != null ? `${story.overall_confidence}%` : "—"}</td>
                  <td>{story.finding_count}</td>
                  <td>{story.entity_count}</td>
                  <td>{story.source_count}</td>
                  <td className="muted">{story.last_seen ? new Date(story.last_seen).toLocaleString() : "—"}</td>
                  <td>
                    <Link to={`/threat-stories/${story.id}`} className="btn-link">
                      Open →
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        {items.length > 0 && (
          <div className="pagination">
            <button className="btn-secondary" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - LIMIT))}>
              ← Prev
            </button>
            <span className="muted text-xs">
              Page {page} of {pages} · {total} stories
            </span>
            <button
              className="btn-secondary"
              disabled={offset + LIMIT >= total}
              onClick={() => setOffset(offset + LIMIT)}
            >
              Next →
            </button>
          </div>
        )}
      </Card>
    </div>
  );
}