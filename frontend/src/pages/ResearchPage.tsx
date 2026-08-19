import { useCallback, useEffect, useState } from "react";
import { ResearchCatalog, fetchResearch } from "../api";
import { PageHeader } from "../components/PageHeader";
import EmptyState from "../components/EmptyState";
import { Card } from "../components/Card";

export default function ResearchPage() {
  const [catalog, setCatalog] = useState<ResearchCatalog | null>(null);
  const [activeCategory, setActiveCategory] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setError(null);
    try {
      const cat = await fetchResearch();
      setCatalog(cat);
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load research");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const visibleCategories = catalog?.categories.filter(
    (c) => activeCategory === null || c.name.toLowerCase().includes(activeCategory.toLowerCase()),
  );

  return (
    <div className="page page-wide">
      <PageHeader
        title="Research & Reference Workspace"
        subtitle="Analyst reference catalog, external databases & OSINT tools — clearly distinguishing integrated feeds from external references"
      />

      {error && <div className="banner error">Error: {error}</div>}
      {loading && <div className="banner">Loading research catalog…</div>}

      {/* FILTER BUTTONS */}
      <div className="chip-row mb-4">
        <button
          className={`chip btn-chip${activeCategory === null ? " active" : ""}`}
          onClick={() => setActiveCategory(null)}
        >
          All Categories
        </button>
        {[
          "CTI Platforms",
          "Threat Intelligence Databases",
          "Dark Web Research",
          "OSINT Tools",
          "MITRE ATT&CK",
          "Vulnerability Intelligence",
        ].map((catName) => (
          <button
            key={catName}
            className={`chip btn-chip${activeCategory === catName ? " active" : ""}`}
            onClick={() => setActiveCategory(catName)}
          >
            {catName}
          </button>
        ))}
      </div>

      {!loading && catalog && (
        <div className="research-sections-grid">
          {visibleCategories?.map((cat) => (
            <Card key={cat.name} title={cat.name} className="research-cat-card span-3 mb-4">
              <div className="research-cards-grid">
                {cat.items.map((item) => (
                  <div key={item.id} className="research-item-box card p-4">
                    <div className="flex justify-between align-start mb-2">
                      <h4 className="font-bold text-md m-0">{item.name}</h4>
                      {item.integrated ? (
                        <span className="chip chip-ok uppercase font-bold text-xs" style={{ background: "#065f46", color: "#34d399", borderColor: "#059669" }}>
                          ✓ Integrated Source
                        </span>
                      ) : (
                        <span className="chip uppercase text-xs muted" style={{ background: "#1f2937", color: "#9ca3af", borderColor: "#374151" }}>
                          Reference Only
                        </span>
                      )}
                    </div>

                    <div className="muted text-xs mb-3">{item.description}</div>

                    <div className="why-relevant-box bg-panel-2 p-2 rounded text-xs mb-3">
                      <span className="font-bold text-accent">Why Relevant:</span>{" "}
                      {item.integrated
                        ? "Ingested automatically into the database pipeline for real-time risk scoring."
                        : "External reference for manual analyst investigation and context validation."}
                    </div>

                    <a
                      href={item.url}
                      target="_blank"
                      rel="noreferrer"
                      className="btn-link text-xs mono font-bold block"
                    >
                      External Reference Link ↗
                    </a>
                  </div>
                ))}
              </div>
            </Card>
          ))}
        </div>
      )}

      {!loading && !catalog && !error && (
        <EmptyState title="No data available" detail="Research catalog is empty." />
      )}
    </div>
  );
}