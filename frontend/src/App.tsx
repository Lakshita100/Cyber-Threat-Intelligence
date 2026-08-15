import { useCallback, useEffect, useState } from "react";
import {
  Finding,
  FindingsQuery,
  Summary,
  fetchFindings,
  fetchSummary,
} from "./api";
import SummaryCards from "./components/SummaryCards";
import FindingsTable from "./components/FindingsTable";
import FilterBar from "./components/FilterBar";
import FindingDetail from "./components/FindingDetail";

const REFRESH_MS = 10_000;

export default function App() {
  const [summary, setSummary] = useState<Summary | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [total, setTotal] = useState(0);
  const [query, setQuery] = useState<FindingsQuery>({ limit: 50 });
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);

  const loadSummary = useCallback(async () => {
    try {
      setSummary(await fetchSummary());
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load summary");
    }
  }, []);

  const loadFindings = useCallback(
    async (q: FindingsQuery, silent: boolean) => {
      if (!silent) setLoading(true);
      setError(null);
      try {
        const page = await fetchFindings(q);
        setFindings(page.items);
        setTotal(page.count);
        setLastUpdated(new Date());
      } catch (e) {
        setError(e instanceof Error ? e.message : "failed to load findings");
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [],
  );

  useEffect(() => {
    void loadSummary();
  }, [loadSummary]);

  useEffect(() => {
    void loadFindings(query, false);
  }, [query, loadFindings]);

  useEffect(() => {
    const timer = setInterval(() => {
      void loadFindings(query, true);
      void loadSummary();
    }, REFRESH_MS);
    return () => clearInterval(timer);
  }, [query, loadFindings, loadSummary]);

  return (
    <div className="app">
      <header className="app-header">
        <h1>OSINT CTI Dashboard</h1>
        <span className="header-sub">Intel findings &amp; enrichment</span>
        <span className="refresh-note">
          {lastUpdated
            ? `updated ${lastUpdated.toLocaleTimeString()} · auto-refresh ${REFRESH_MS / 1000}s`
            : "auto-refresh on"}
        </span>
      </header>

      {summary && <SummaryCards summary={summary} />}

      <FilterBar query={query} onQueryChange={setQuery} />

      {error && <div className="banner error">Error: {error}</div>}

      <FindingsTable
        findings={findings}
        total={total}
        loading={loading}
        limit={query.limit ?? 50}
        offset={query.offset ?? 0}
        onPageChange={(offset) => setQuery((q) => ({ ...q, offset }))}
        onSelect={(f) => setSelectedId(f.id)}
      />

      <FindingDetail findingId={selectedId} onClose={() => setSelectedId(null)} />
    </div>
  );
}
