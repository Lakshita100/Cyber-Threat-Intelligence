import {
  FormEvent,
  KeyboardEvent,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  IocSearchResult,
  IocSuggestion,
  IocStats,
  fetchIocStats,
  fetchIocSuggestions,
  searchIocs,
  formatRelative,
} from "../api";
import { PageHeader } from "../components/PageHeader";
import { SeverityBadge } from "../components/Badges";
import EmptyState from "../components/EmptyState";
import { defangToMachine, detectType, typeLabel, IOC_TYPES } from "../lib/ioc";

const HISTORY_KEY = "ioc-search-history";

function readHistory(): string[] {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? parsed.filter((x) => typeof x === "string") : [];
  } catch {
    return [];
  }
}

function writeHistory(entries: string[]) {
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(entries.slice(0, 8)));
  } catch {
    // ignore storage failures
  }
}

export default function IocSearchPage() {
  const [query, setQuery] = useState("");
  const [activeType, setActiveType] = useState<string | null>(null);
  const [results, setResults] = useState<IocSearchResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [searched, setSearched] = useState(false);

  const [stats, setStats] = useState<IocStats | null>(null);
  const [statsLoading, setStatsLoading] = useState(true);
  const [statsError, setStatsError] = useState(false);

  const [suggestions, setSuggestions] = useState<IocSuggestion[]>([]);
  const [suggestOpen, setSuggestOpen] = useState(false);
  const [suggestIndex, setSuggestIndex] = useState(-1);
  const suggestTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const [history, setHistory] = useState<string[]>(() => readHistory());

  const loadStats = useCallback(async () => {
    setStatsLoading(true);
    setStatsError(false);
    try {
      setStats(await fetchIocStats());
    } catch {
      setStatsError(true);
    } finally {
      setStatsLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadStats();
  }, [loadStats]);

  const pushHistory = useCallback((term: string) => {
    const t = term.trim();
    if (!t) return;
    setHistory((prev) => {
      const next = [t, ...prev.filter((x) => x !== t)].slice(0, 8);
      writeHistory(next);
      return next;
    });
  }, []);

  const clearHistory = useCallback(() => {
    setHistory([]);
    writeHistory([]);
  }, []);

  const runSearch = useCallback(
    async (q: string, type?: string) => {
      const term = q.trim();
      if (!term && !type) return;
      setLoading(true);
      setError(null);
      setSearched(true);
      setSuggestOpen(false);
      try {
        const res = await searchIocs(term, type ?? undefined);
        setResults(res);
        if (term) pushHistory(term);
      } catch (err) {
        setError(err instanceof Error ? err.message : "search failed");
        setResults(null);
      } finally {
        setLoading(false);
      }
    },
    [pushHistory],
  );

  const onSubmit = useCallback(
    (e: FormEvent) => {
      e.preventDefault();
      void runSearch(query, activeType ?? undefined);
    },
    [query, activeType, runSearch],
  );

  const onFilterClick = useCallback(
    (typeKey: string) => {
      if (activeType === typeKey) {
        setActiveType(null);
        if (query.trim()) void runSearch(query);
        return;
      }
      setActiveType(typeKey);
      void runSearch(query, typeKey);
    },
    [activeType, query, runSearch],
  );

  const onExampleClick = useCallback(
    (value: string, type?: string) => {
      setQuery(value);
      setActiveType(type ?? null);
      void runSearch(value, type);
    },
    [runSearch],
  );

  // Debounced defang-aware suggestions while typing.
  const onQueryChange = useCallback((value: string) => {
    setQuery(value);
    setSuggestIndex(-1);
    if (suggestTimer.current) clearTimeout(suggestTimer.current);
    const v = value.trim();
    if (v.length < 2) {
      setSuggestions([]);
      setSuggestOpen(false);
      return;
    }
    suggestTimer.current = setTimeout(async () => {
      try {
        const res = await fetchIocSuggestions(v, 8);
        setSuggestions(res.items);
        setSuggestOpen(res.items.length > 0);
      } catch {
        setSuggestions([]);
        setSuggestOpen(false);
      }
    }, 220);
  }, []);

  useEffect(() => {
    return () => {
      if (suggestTimer.current) clearTimeout(suggestTimer.current);
    };
  }, []);

  const onSuggestSelect = useCallback(
    (item: IocSuggestion) => {
      setQuery(item.indicator_value);
      setSuggestOpen(false);
      setSuggestIndex(-1);
      void runSearch(item.indicator_value);
    },
    [runSearch],
  );

  const onInputKeyDown = useCallback(
    (e: KeyboardEvent<HTMLInputElement>) => {
      if (!suggestOpen || suggestions.length === 0) return;
      if (e.key === "ArrowDown") {
        e.preventDefault();
        setSuggestIndex((i) => (i + 1) % suggestions.length);
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setSuggestIndex((i) => (i <= 0 ? suggestions.length - 1 : i - 1));
      } else if (e.key === "Enter") {
        if (suggestIndex >= 0 && suggestions[suggestIndex]) {
          e.preventDefault();
          onSuggestSelect(suggestions[suggestIndex]);
        }
      } else if (e.key === "Escape") {
        setSuggestOpen(false);
      }
    },
    [suggestOpen, suggestions, suggestIndex, onSuggestSelect],
  );

  const detectedType = useMemo(
    () => (query.trim() ? detectType(query) : null),
    [query],
  );

  const canSearch = query.trim().length > 0 || !!activeType;

  const statsByType = useMemo(() => {
    const map = new Map<string, number>();
    if (stats) for (const t of stats.by_type) map.set(t.type, t.count);
    return map;
  }, [stats]);

  return (
    <div className="page page-wide ioc-search-page">
      <PageHeader
        title="IOC Search"
        subtitle="Defang-aware search across collected indicators"
      />

      <form className="search-bar ioc-search-bar" onSubmit={onSubmit}>
        <div className="ioc-search-input-wrap">
          <input
            className="search-input"
            value={query}
            onChange={(e) => onQueryChange(e.target.value)}
            onKeyDown={onInputKeyDown}
            onBlur={() => setTimeout(() => setSuggestOpen(false), 150)}
            placeholder="e.g. 9.9.9.9, CVE-2024-1234, evil[.]com, user@example[.]com"
            autoFocus
          />
          {suggestOpen && suggestions.length > 0 && (
            <div className="suggestion-dropdown">
              {suggestions.map((s, i) => (
                <button
                  key={`${s.indicator_type}:${s.indicator_value}`}
                  type="button"
                  className={`suggestion-item ${i === suggestIndex ? "active" : ""}`}
                  onMouseDown={(e) => {
                    e.preventDefault();
                    onSuggestSelect(s);
                  }}
                >
                  <span className="chip suggestion-type">{typeLabel(s.indicator_type)}</span>
                  <span className="suggestion-value mono" title={s.indicator_value}>{s.indicator_value}</span>
                  <span className="suggestion-risk muted">
                    {s.max_risk != null ? `risk ${s.max_risk}` : ""}
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>
        <button
          className="btn-primary"
          type="submit"
          disabled={loading || !canSearch}
        >
          {loading ? "Searching…" : "Search"}
        </button>
      </form>

      <div className="ioc-type-pills mb-4">
        <span className="muted font-bold text-xs uppercase mr-2">Quick Filter:</span>
        {IOC_TYPES.map((typeKey) => (
          <button
            key={typeKey}
            type="button"
            className={`chip btn-chip ${activeType === typeKey ? "active" : ""}`}
            onClick={() => onFilterClick(typeKey)}
          >
            {typeKey}
            {statsByType.get(typeKey) != null && (
              <span className="pill-count">{statsByType.get(typeKey)}</span>
            )}
          </button>
        ))}
      </div>

      {loading && (
        <div className="banner ioc-searching">
          <span className="spinner" aria-hidden="true" />
          Searching IOC database…
        </div>
      )}

      {error && (
        <div className="banner error ioc-error">
          <div className="ioc-error-title">Unable to search IOC database</div>
          <div className="ioc-error-detail mono">{error}</div>
          <button
            className="btn-primary"
            type="button"
            onClick={() => void runSearch(query, activeType ?? undefined)}
          >
            Retry
          </button>
        </div>
      )}

      {searched && !loading && !error && (
        <ResultsView
          query={query}
          activeType={activeType}
          results={results}
          onExampleClick={onExampleClick}
        />
      )}

      {!searched && !error && (
        <OverviewView
          stats={stats}
          loading={statsLoading}
          statsError={statsError}
          history={history}
          onRetryStats={loadStats}
          onExampleClick={onExampleClick}
          onFilterClick={onFilterClick}
          onHistoryClick={(term) => onExampleClick(term)}
          onClearHistory={clearHistory}
          detectedType={detectedType}
          activeType={activeType}
        />
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// SEARCH RESULTS
// ---------------------------------------------------------------------------

function ResultsView({
  query,
  activeType,
  results,
  onExampleClick,
}: {
  query: string;
  activeType: string | null;
  results: IocSearchResult | null;
  onExampleClick: (value: string, type?: string) => void;
}) {
  const navigate = useNavigate();
  const normalized = results?.normalized || (query.trim() ? defangToMachine(query) : "");
  const detected = results?.detected_type || detectType(query);

  const heading = activeType && !query.trim()
    ? `Showing ${typeLabel(activeType)} indicators`
    : `Search Results for: ${query.trim()}`;

  if (!results || results.count === 0) {
    return (
      <div className="ioc-results">
        <div className="table-toolbar results-header">{heading}</div>
        <div className="empty-state no-results">
          <div className="empty-icon">⌕</div>
          <h3>No matching indicators found</h3>
          {query.trim() && (
            <p>
              Search: <span className="mono">{query.trim()}</span>
            </p>
          )}
          {normalized && normalized !== query.trim().toLowerCase() && (
            <p>
              Normalized: <span className="mono">{normalized}</span>
            </p>
          )}
          <div className="no-results-tips">
            <p className="muted">Try:</p>
            <ul>
              <li>removing the IOC type filter</li>
              <li>checking the spelling</li>
              <li>using the defanged format (e.g. evil[.]com)</li>
              <li>searching another indicator type</li>
            </ul>
          </div>
          <p className="muted">Try searching:</p>
          <div className="chip-row">
            <button type="button" className="chip btn-chip example-chip" onClick={() => onExampleClick("178[.]62[.]3[.]223")}>
              178[.]62[.]3[.]223
            </button>
            <button type="button" className="chip btn-chip example-chip" onClick={() => onExampleClick("CVE-2024-3094")}>
              CVE-2024-3094
            </button>
            <button type="button" className="chip btn-chip example-chip" onClick={() => onExampleClick("vice[.]cx")}>
              vice[.]cx
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="ioc-results">
      <div className="table-toolbar results-header">
        <span>{heading}</span>
        <span className="muted">
          {results.count} matching indicator{results.count === 1 ? "" : "s"} found
          {normalized && normalized !== query.trim().toLowerCase() && (
            <span className="results-normalized mono"> · normalized: {normalized}</span>
          )}
          {detected && !activeType && (
            <span className="chip suggestion-type">detected {typeLabel(detected)}</span>
          )}
        </span>
      </div>

      <div className="table-wrap">
        <div className="table-scroll">
          <table className="findings-table ioc-results-table">
            <thead>
              <tr>
                <th>Indicator</th>
                <th>Type</th>
                <th>Risk</th>
                <th>Severity</th>
                <th>Source</th>
                <th>First Seen</th>
                <th>Last Seen</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {results.items.map((item, idx) => (
                <tr
                  key={item.id ?? `${item.indicator_type}:${item.indicator_value}:${idx}`}
                  className="clickable-row"
                  onClick={() =>
                    navigate(`/ioc/${encodeURIComponent(item.indicator_type)}/${encodeURIComponent(item.indicator_value)}`)
                  }
                >
                  <td className="mono" title={item.indicator_value}>{item.indicator_value}</td>
                  <td className="mono">{typeLabel(item.indicator_type)}</td>
                  <td className="mono">{Math.round(item.risk_score * 100)}/100</td>
                  <td>
                    <SeverityBadge severity={item.severity} />
                  </td>
                  <td>{item.source_name}</td>
                  <td className="muted">{formatRelative(item.created_at)}</td>
                  <td className="muted">{formatRelative(item.created_at)}</td>
                  <td>
                    <Link
                      className="btn-link"
                      to={`/ioc/${encodeURIComponent(item.indicator_type)}/${encodeURIComponent(item.indicator_value)}`}
                      onClick={(e) => e.stopPropagation()}
                    >
                      Detail →
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="result-cards">
        {results.items.map((item, idx) => (
          <Link
            key={item.id ?? `${item.indicator_type}:${item.indicator_value}:${idx}`}
            className="result-card"
            to={`/ioc/${encodeURIComponent(item.indicator_type)}/${encodeURIComponent(item.indicator_value)}`}
          >
            <div className="result-card-head">
              <span className="mono result-card-value" title={item.indicator_value}>{item.indicator_value}</span>
              <SeverityBadge severity={item.severity} />
            </div>
            <div className="result-card-meta muted">
              {typeLabel(item.indicator_type)} · risk {Math.round(item.risk_score * 100)}/100
            </div>
            <div className="result-card-meta muted">
              {item.source_name} · {formatRelative(item.created_at)}
            </div>
          </Link>
        ))}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// INITIAL OVERVIEW (not yet searched)
// ---------------------------------------------------------------------------

const TYPE_DESCRIPTIONS: Record<string, string> = {
  ipv4: "Malicious or suspicious IPv4 addresses",
  ipv6: "Malicious or suspicious IPv6 addresses",
  domain: "Suspicious or malicious domains",
  url: "Suspicious URLs (including hxxp/defanged forms)",
  hash: "SHA-256 / SHA-1 / MD5 file hashes",
  email: "Suspicious email addresses",
  cve: "Vulnerability identifiers",
  onion: "Dark-web / onion addresses",
};

function OverviewView({
  stats,
  loading,
  statsError,
  history,
  onRetryStats,
  onExampleClick,
  onFilterClick,
  onHistoryClick,
  onClearHistory,
  detectedType,
  activeType,
}: {
  stats: IocStats | null;
  loading: boolean;
  statsError: boolean;
  history: string[];
  onRetryStats: () => void;
  onExampleClick: (value: string, type?: string) => void;
  onFilterClick: (type: string) => void;
  onHistoryClick: (term: string) => void;
  onClearHistory: () => void;
  detectedType: string | null;
  activeType: string | null;
}) {
  return (
    <div className="ioc-overview">
      <div className="ioc-section">
        <h3 className="section-title">IOC DATABASE</h3>
        {loading ? (
          <div className="stats-grid ioc-stats-grid">
            {Array.from({ length: 9 }).map((_, i) => (
              <div key={i} className="stat skeleton-stat">
                <span className="skeleton-block" style={{ width: "60%" }} />
                <span className="skeleton-block" style={{ width: "34%" }} />
              </div>
            ))}
          </div>
        ) : statsError || !stats ? (
          <div className="banner error">
            <div className="ioc-error-title">Unable to load IOC statistics</div>
            <button className="btn-primary" type="button" onClick={onRetryStats}>
              Retry
            </button>
          </div>
        ) : (
          <div className="stats-grid ioc-stats-grid">
            <div className="stat ioc-stat-total">
              <span className="stat-label">Total Indicators</span>
              <span className="stat-value">{stats.total_iocs}</span>
              <span className="stat-trend muted">across {stats.total_findings} findings</span>
            </div>
            {stats.by_type.map((t) => (
              <button
                key={t.type}
                type="button"
                className={`stat ioc-stat-click ${activeType === t.type ? "active" : ""}`}
                onClick={() => onFilterClick(t.type)}
                title={`Browse ${typeLabel(t.type)} indicators`}
              >
                <span className="stat-label">{typeLabel(t.type)}</span>
                <span className="stat-value mono">{t.count}</span>
              </button>
            ))}
          </div>
        )}
      </div>

      <div className="ioc-section">
        <h3 className="section-title">WHAT CAN YOU SEARCH?</h3>
        <div className="ioc-example-grid">
          {(stats?.by_type.length ? stats.by_type : []).map((t) => (
            <div key={t.type} className="ioc-example-card">
              <div className="ioc-example-head">
                <span className="ioc-example-type">{typeLabel(t.type)}</span>
                <span className="chip">{t.count}</span>
              </div>
              <p className="ioc-example-desc muted">{TYPE_DESCRIPTIONS[t.type] ?? "Indicators collected by the platform"}</p>
              {t.examples.length > 0 ? (
                <div className="chip-row">
                  {t.examples.map((ex) => (
                    <button
                      key={ex}
                      type="button"
                      className="chip btn-chip example-chip"
                      onClick={() => onExampleClick(ex, t.type)}
                      title={`Search ${ex}`}
                    >
                      {ex}
                    </button>
                  ))}
                </div>
              ) : (
                <button
                  type="button"
                  className="chip btn-chip example-chip"
                  onClick={() => onFilterClick(t.type)}
                >
                  Browse {typeLabel(t.type)} indicators →
                </button>
              )}
            </div>
          ))}
          {!loading && !statsError && stats && stats.by_type.length === 0 && (
            <EmptyState title="No indicators collected yet" detail="Collected IOC data will appear here as collectors run." />
          )}
        </div>
      </div>

      <div className="ioc-section">
        <h3 className="section-title">RECENT IOC ACTIVITY</h3>
        {loading ? (
          <div className="skeleton-block" style={{ height: "120px" }} />
        ) : statsError || !stats || stats.recent.length === 0 ? (
          <EmptyState
            title="No recent activity"
            detail="Recent indicators will appear here as collectors run."
          />
        ) : (
          <div className="table-wrap">
            <div className="table-scroll">
              <table className="mini-table ioc-recent-table">
                <thead>
                  <tr>
                    <th>Indicator</th>
                    <th>Type</th>
                    <th>Risk</th>
                    <th>Severity</th>
                    <th>Source</th>
                    <th>Observed</th>
                  </tr>
                </thead>
                <tbody>
                  {stats.recent.map((r) => (
                    <tr
                      key={`${r.indicator_type}:${r.indicator_value}`}
                      className="clickable-row"
                      onClick={() => onExampleClick(r.indicator_value, r.indicator_type)}
                    >
                      <td className="mono" title={r.indicator_value}>{r.indicator_value}</td>
                      <td className="mono">{typeLabel(r.indicator_type)}</td>
                      <td className="mono">{r.risk_score != null ? `${r.risk_score}/100` : "—"}</td>
                      <td>{r.severity ? <SeverityBadge severity={r.severity} /> : "—"}</td>
                      <td>{r.source_name ?? (r.sources.length ? r.sources[0] : "—")}</td>
                      <td className="muted">{formatRelative(r.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="recent-cards">
              {stats.recent.map((r) => (
                <button
                  key={`${r.indicator_type}:${r.indicator_value}`}
                  type="button"
                  className="result-card recent-card"
                  onClick={() => onExampleClick(r.indicator_value, r.indicator_type)}
                >
                  <div className="result-card-head">
                    <span className="mono result-card-value" title={r.indicator_value}>{r.indicator_value}</span>
                    {r.severity ? <SeverityBadge severity={r.severity} /> : null}
                  </div>
                  <div className="result-card-meta muted">
                    {typeLabel(r.indicator_type)} · {r.risk_score != null ? `risk ${r.risk_score}` : "no risk"}
                  </div>
                  <div className="result-card-meta muted">
                    {r.source_name ?? "—"} · {formatRelative(r.last_seen)}
                  </div>
                </button>
              ))}
            </div>
          </div>
        )}
      </div>

      {detectedType && (
        <div className="ioc-section">
          <h3 className="section-title">QUICK TYPE HINT</h3>
          <p className="muted">
            Input looks like a <span className="chip">{typeLabel(detectedType)}</span>. Press Enter or click Search
            to run an auto-detected {typeLabel(detectedType)} search.
          </p>
        </div>
      )}

      {history.length > 0 && (
        <div className="ioc-section">
          <h3 className="section-title">
            RECENT SEARCHES
            <button type="button" className="btn-link" onClick={onClearHistory}>
              Clear
            </button>
          </h3>
          <div className="chip-row">
            {history.map((h) => (
              <button key={h} type="button" className="chip btn-chip example-chip" title={h} onClick={() => onHistoryClick(h)}>
                {h}
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}