import { useCallback, useEffect, useState } from "react";
import { ResearchCatalog, fetchResearch } from "../api";
import { PageHeader } from "../components/PageHeader";
import EmptyState from "../components/EmptyState";

export default function ResearchPage() {
  const [catalog, setCatalog] = useState<ResearchCatalog | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setError(null);
    try {
      setCatalog(await fetchResearch());
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load research");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="page">
      <PageHeader title="Research" subtitle="Reference sources for threat intelligence workflows" />

      {error && <div className="banner error">Error: {error}</div>}
      {loading && <div className="banner">Loading…</div>}

      {!loading && catalog && (
        <div className="research-grid">
          {catalog.categories.map((cat) => (
            <div key={cat.name} className="research-cat">
              <h3>{cat.name}</h3>
              {cat.items.map((item) => (
                <div key={item.id} className="research-item">
                  <div className="research-head">
                    <a href={item.url} target="_blank" rel="noreferrer" className="research-name">
                      {item.name}
                    </a>
                    {item.integrated ? (
                      <span className="chip chip-ok">integrated</span>
                    ) : (
                      <span className="chip">not integrated</span>
                    )}
                  </div>
                  <div className="research-desc muted">{item.description}</div>
                </div>
              ))}
            </div>
          ))}
        </div>
      )}

      {!loading && !catalog && !error && (
        <EmptyState title="No data available" detail="Research catalog is empty." />
      )}
    </div>
  );
}