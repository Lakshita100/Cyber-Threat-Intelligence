import { FormEvent, useCallback, useState } from "react";
import { Link } from "react-router-dom";
import { IocSearchResult, searchIocs } from "../api";
import { PageHeader } from "../components/PageHeader";
import { SeverityBadge } from "../components/Badges";
import EmptyState from "../components/EmptyState";

export default function IocSearchPage() {
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<IocSearchResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [searched, setSearched] = useState(false);

  const onSearch = useCallback(
    async (e: FormEvent) => {
      e.preventDefault();
      if (!query.trim()) return;
      setLoading(true);
      setError(null);
      setSearched(true);
      try {
        setResults(await searchIocs(query.trim()));
      } catch (err) {
        setError(err instanceof Error ? err.message : "search failed");
        setResults(null);
      } finally {
        setLoading(false);
      }
    },
    [query],
  );

  return (
    <div className="page">
      <PageHeader
        title="IOC Search"
        subtitle="Defang-aware search across collected indicators"
      />

      <form className="search-bar" onSubmit={onSearch}>
        <input
          className="search-input"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="e.g. 9.9.9.9, CVE-2024-1234, evil[.]com, user@example[.]com"
          autoFocus
        />
        <button className="btn-primary" type="submit" disabled={loading || !query.trim()}>
          {loading ? "Searching…" : "Search"}
        </button>
      </form>

      <div className="ioc-type-pills mb-4">
        <span className="muted font-bold text-xs uppercase mr-2">Quick Filter:</span>
        {["ipv4", "ipv6", "domain", "url", "hash", "email", "cve", "onion"].map((typeKey) => (
          <button
            key={typeKey}
            type="button"
            className="chip btn-chip"
            onClick={() => {
              setQuery(typeKey);
              void searchIocs(typeKey).then(setResults).catch(() => setResults(null)).finally(() => setSearched(true));
            }}
          >
            {typeKey}
          </button>
        ))}
      </div>

      {error && <div className="banner error">Error: {error}</div>}

      {searched && results && results.count === 0 && (
        <EmptyState title="No matches" detail="No findings match that IOC value." />
      )}

      {results && results.count > 0 && (
        <div className="table-wrap">
          <div className="table-toolbar">{results.count} matching finding(s)</div>
          <table className="findings-table">
            <thead>
              <tr>
                <th>Indicator</th>
                <th>Type</th>
                <th>Source</th>
                <th>Severity</th>
                <th>Risk</th>
                <th>Investigate</th>
              </tr>
            </thead>
            <tbody>
              {results.items.map((item) => (
                <tr key={item.id}>
                  <td className="mono">{item.indicator_value}</td>
                  <td className="mono">{item.indicator_type}</td>
                  <td>{item.source_name}</td>
                  <td>
                    <SeverityBadge severity={item.severity} />
                  </td>
                  <td className="mono">{Math.round(item.risk_score * 100)}/100</td>
                  <td>
                    <Link
                      className="btn-link"
                      to={`/ioc/${encodeURIComponent(item.indicator_type)}/${encodeURIComponent(item.indicator_value)}`}
                    >
                      Detail →
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}