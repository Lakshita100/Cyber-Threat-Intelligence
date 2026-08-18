import { useEffect, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  SearchResult,
  fetchDashboardSummary,
  fetchUnresolvedAlerts,
  formatRelative,
  formatTime,
  globalSearch,
} from "../api";

const SEARCH_DEBOUNCE_MS = 300;
const REFRESH_MS = 20_000;

export default function TopBar() {
  const navigate = useNavigate();
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<SearchResult[]>([]);
  const [searching, setSearching] = useState(false);
  const [open, setOpen] = useState(false);
  const [unresolved, setUnresolved] = useState<number | null>(null);
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);
  const [live, setLive] = useState(false);
  const boxRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let cancelled = false;
    const refresh = async () => {
      try {
        const [alerts, summary] = await Promise.all([
          fetchUnresolvedAlerts(),
          fetchDashboardSummary(),
        ]);
        if (cancelled) return;
        setUnresolved(alerts.count);
        setLastUpdated(summary.last_updated);
        setLive(true);
      } catch {
        if (!cancelled) setLive(false);
      }
    };
    void refresh();
    const timer = setInterval(() => void refresh(), REFRESH_MS);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, []);

  useEffect(() => {
    if (!query.trim()) {
      setResults([]);
      setOpen(false);
      return;
    }
    let cancelled = false;
    setSearching(true);
    const timer = setTimeout(() => {
      globalSearch(query.trim(), 8)
        .then((page) => {
          if (!cancelled) {
            setResults(page.results);
            setOpen(true);
          }
        })
        .catch(() => {
          if (!cancelled) setResults([]);
        })
        .finally(() => {
          if (!cancelled) setSearching(false);
        });
    }, SEARCH_DEBOUNCE_MS);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [query]);

  useEffect(() => {
    const onClick = (e: MouseEvent) => {
      if (boxRef.current && !boxRef.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", onClick);
    return () => document.removeEventListener("mousedown", onClick);
  }, []);

  const go = (result: SearchResult) => {
    setOpen(false);
    setQuery("");
    if (result.type === "finding" && result.ioc?.type && result.ioc?.value) {
      navigate(`/ioc/${encodeURIComponent(result.ioc.type)}/${encodeURIComponent(result.ioc.value)}`);
      return;
    }
    if (result.type === "knowledge") {
      navigate("/knowledge");
      return;
    }
    if (result.type === "reference") {
      navigate("/research");
      return;
    }
    navigate("/findings");
  };

  return (
    <header className="topbar">
      <div className="topbar-brand">
        <span className="brand-mark">◈</span>
        <span className="topbar-brand-name">OSINT CTI Platform</span>
        <span className="brand-sub">Live Cyber Threat Intelligence</span>
      </div>

      <div className="topbar-search" ref={boxRef}>
        <input
          className="search-input"
          placeholder="Search IOCs, findings, knowledge, references…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onFocus={() => query.trim() && setOpen(true)}
          aria-label="Global search"
        />
        {searching && <span className="topbar-searching">…</span>}
        {open && (
          <div className="search-results" role="listbox">
            {results.length === 0 ? (
              <div className="search-empty muted">No results for “{query}”.</div>
            ) : (
              results.map((r, i) => (
                <button key={`${r.type}:${i}`} className="search-result" onClick={() => go(r)}>
                  <span className={`chip search-type`}>{r.type}</span>
                  <span className="search-result-body">
                    <span className="search-result-title">{r.title}</span>
                    <span className="search-result-sub muted">{r.subtitle}</span>
                  </span>
                </button>
              ))
            )}
          </div>
        )}
      </div>

      <div className="topbar-status">
        <span className={`live-dot${live ? " on" : ""}`} title={live ? "API reachable" : "API unreachable"} />
        <span className="topbar-label">LIVE MONITORING</span>
        <span className="topbar-time mono">
          {lastUpdated ? `Updated ${formatRelative(lastUpdated)} · ${formatTime(lastUpdated)}` : "No data"}
        </span>
      </div>

      <div className="topbar-actions">
        <Link to="/alerts" className="alert-bell" title={`${unresolved ?? 0} unresolved alert(s)`} aria-label="Alerts">
          <span className="alert-bell-icon">⚠</span>
          {unresolved != null && unresolved > 0 && <span className="alert-badge">{unresolved}</span>}
        </Link>
        <div className="analyst">
          <div className="analyst-avatar">A</div>
          <div className="analyst-meta">
            <div className="analyst-name">Analyst</div>
            <div className="analyst-role">ANALYST</div>
          </div>
        </div>
      </div>
    </header>
  );
}