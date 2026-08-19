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

  const [profileOpen, setProfileOpen] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);

  const boxRef = useRef<HTMLDivElement>(null);
  const profileRef = useRef<HTMLDivElement>(null);
  const notifRef = useRef<HTMLDivElement>(null);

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
      if (profileRef.current && !profileRef.current.contains(e.target as Node)) setProfileOpen(false);
      if (notifRef.current && !notifRef.current.contains(e.target as Node)) setNotificationsOpen(false);
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "/" && document.activeElement?.tagName !== "INPUT" && document.activeElement?.tagName !== "TEXTAREA") {
        e.preventDefault();
        const input = boxRef.current?.querySelector("input");
        if (input) input.focus();
      }
    };
    document.addEventListener("mousedown", onClick);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onClick);
      document.removeEventListener("keydown", onKeyDown);
    };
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
    navigate("/dashboard");
  };

  return (
    <header className="topbar flex justify-between items-center px-4 py-2 border-b border-border bg-panel">
      {/* LEFT: Shield Logo, Title, Subtitle */}
      <div className="topbar-brand flex items-center gap-3">
        <span className="brand-mark text-2xl">🛡️</span>
        <div>
          <div className="topbar-brand-name font-bold text-base text-text">Cyber Threat Intelligence Platform</div>
          <div className="brand-sub text-xs text-muted">Detect • Analyze • Respond</div>
        </div>
      </div>

      {/* CENTER: Global Search Box (press / to focus) */}
      <div className="topbar-search relative" ref={boxRef}>
        <input
          className="search-input"
          placeholder="Search IOCs, findings, knowledge, references… (Press /)"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onFocus={() => query.trim() && setOpen(true)}
          aria-label="Global search"
        />
        {searching && <span className="topbar-searching">…</span>}
        {open && (
          <div className="search-results absolute left-0 right-0 top-full mt-1 bg-panel border border-border rounded shadow-lg z-50 p-2" role="listbox">
            {results.length === 0 ? (
              <div className="search-empty muted text-xs p-2">No results for “{query}”.</div>
            ) : (
              results.map((r, i) => (
                <button key={`${r.type}:${i}`} className="search-result flex items-center justify-between w-full p-2 hover:bg-panel-2 rounded text-left text-xs" onClick={() => go(r)}>
                  <span className="chip search-type mr-2">{r.type}</span>
                  <span className="search-result-body flex-1">
                    <span className="search-result-title font-bold block">{r.title}</span>
                    <span className="search-result-sub muted block text-xs">{r.subtitle}</span>
                  </span>
                </button>
              ))
            )}
          </div>
        )}
      </div>

      {/* RIGHT: Live Monitoring, Clock Timestamp, Notification Bell, Analyst Profile */}
      <div className="topbar-actions flex items-center gap-4">
        {/* GREEN STATUS DOT & LIVE MONITORING */}
        <div className="flex items-center gap-2 text-xs bg-panel-2 px-2.5 py-1 rounded border border-border">
          <span className={`live-dot${live ? " on" : ""}`} title={live ? "API reachable" : "API unreachable"} />
          <span className="text-green-400 font-bold">Live Monitoring</span>
        </div>

        {/* CLOCK ICON & LAST UPDATED TIMESTAMP */}
        <div className="flex items-center gap-1.5 text-xs text-muted bg-panel-2 px-2.5 py-1 rounded border border-border">
          <span>🕒</span>
          <span className="mono">
            {lastUpdated ? `Last Updated: ${formatRelative(lastUpdated)} (${formatTime(lastUpdated)})` : "Last Updated: Connecting…"}
          </span>
        </div>

        {/* NOTIFICATION BELL & UNREAD COUNT */}
        <div className="relative" ref={notifRef}>
          <button
            className="alert-bell p-2 rounded hover:bg-panel-2 relative"
            title={`${unresolved ?? 0} unresolved alert(s)`}
            aria-label="Alerts"
            onClick={() => setNotificationsOpen((prev) => !prev)}
          >
            <span className="alert-bell-icon text-lg">🔔</span>
            {unresolved != null && unresolved > 0 && (
              <span className="alert-badge absolute -top-1 -right-1 bg-red-600 text-white text-xs px-1.5 py-0.5 rounded-full font-bold">
                {unresolved}
              </span>
            )}
          </button>

          {notificationsOpen && (
            <div className="notifications-dropdown absolute right-0 top-full mt-2 w-72 bg-panel border border-border rounded shadow-xl z-50 p-3">
              <div className="flex justify-between items-center border-b pb-2 mb-2">
                <span className="font-bold text-xs">Security Alerts Console</span>
                <span className="chip chip-ok text-xs">{unresolved ?? 0} Unresolved</span>
              </div>
              <p className="text-xs text-muted mb-2">
                Alerts are automatically derived from critical & high severity findings.
              </p>
              <Link
                to="/threat-feed"
                className="btn-primary block text-center text-xs py-1.5 rounded"
                onClick={() => setNotificationsOpen(false)}
              >
                View Threat Feed & Alerts →
              </Link>
            </div>
          )}
        </div>

        {/* ANALYST AVATAR, NAME & ROLE, PROFILE DROPDOWN */}
        <div className="relative" ref={profileRef}>
          <button
            className="analyst flex items-center gap-2 p-1 rounded hover:bg-panel-2 cursor-pointer"
            onClick={() => setProfileOpen((prev) => !prev)}
          >
            <div className="analyst-avatar w-8 h-8 rounded-full bg-accent text-white flex items-center justify-center font-bold text-xs">
              SA
            </div>
            <div className="analyst-meta text-left">
              <div className="analyst-name font-bold text-xs text-text">Security Analyst</div>
              <div className="analyst-role text-muted text-xs">Analyst</div>
            </div>
          </button>

          {profileOpen && (
            <div className="profile-dropdown absolute right-0 top-full mt-2 w-56 bg-panel border border-border rounded shadow-xl z-50 p-3 text-xs">
              <div className="border-b pb-2 mb-2">
                <div className="font-bold">Security Analyst</div>
                <div className="text-muted text-xs">analyst@soc.cti.internal</div>
              </div>
              <div className="mb-2">
                <span className="stat-label block text-xs mb-1">Active Role:</span>
                <span className="chip mono text-xs">Analyst</span>
              </div>
              <div className="border-t pt-2 mt-2">
                <Link to="/settings" className="btn-link block text-xs mb-1" onClick={() => setProfileOpen(false)}>
                  ⚙ Platform Settings & Role Access
                </Link>
              </div>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}