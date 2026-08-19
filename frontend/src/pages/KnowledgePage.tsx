import { useCallback, useEffect, useState } from "react";
import { KnowledgeArticle, fetchKnowledge, fetchKnowledgeArticle } from "../api";
import { PageHeader } from "../components/PageHeader";
import EmptyState from "../components/EmptyState";

const TARGET_CATEGORIES = [
  { key: "cyber_basics", name: "Cyber Threat Basics" },
  { key: "ioc_types", name: "IOC Types" },
  { key: "risk_scoring", name: "Risk Scoring" },
  { key: "mitre_attck", name: "MITRE ATT&CK" },
  { key: "threat_actors", name: "Threat Actors" },
  { key: "malware", name: "Malware" },
  { key: "mitigation", name: "Mitigation Strategies" },
];

export default function KnowledgePage() {
  const [articles, setArticles] = useState<KnowledgeArticle[]>([]);
  const [active, setActive] = useState<KnowledgeArticle | null>(null);
  const [category, setCategory] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setError(null);
    try {
      const catalog = await fetchKnowledge();
      setArticles(catalog.articles);
      if (catalog.articles.length > 0) {
        setActive(catalog.articles[0]);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load knowledge base");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const open = useCallback(async (id: string) => {
    setError(null);
    try {
      setActive(await fetchKnowledgeArticle(id));
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load article");
    }
  }, []);

  const visible = articles.filter((a) => {
    const matchesCat = category === null || a.category === category || a.category.toLowerCase().includes(category.toLowerCase());
    const matchesSearch = !searchQuery.trim() || a.title.toLowerCase().includes(searchQuery.toLowerCase()) || a.summary.toLowerCase().includes(searchQuery.toLowerCase());
    return matchesCat && matchesSearch;
  });

  const relatedArticles = articles.filter((a) => active && a.id !== active.id && a.category === active.category).slice(0, 3);

  return (
    <div className="page page-wide">
      <PageHeader title="Knowledge Base" subtitle="Structured CTI intelligence playbooks, ATT&CK framework & operational guides" />

      {error && <div className="banner error">Error: {error}</div>}
      {loading && <div className="banner">Loading knowledge base catalog…</div>}

      <div className="mb-4">
        <input
          className="search-input"
          placeholder="Search knowledge articles, ATT&CK techniques, playbooks..."
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
        />
      </div>

      {!loading && (
        <div className="kb-layout-grid">
          {/* CATEGORY SIDEBAR */}
          <aside className="kb-side card">
            <h3 className="stat-label mb-2">CATEGORIES</h3>
            <button
              className={`kb-cat-btn${category === null ? " active" : ""}`}
              onClick={() => setCategory(null)}
            >
              All Articles ({articles.length})
            </button>
            {TARGET_CATEGORIES.map((cat) => (
              <button
                key={cat.key}
                className={`kb-cat-btn${category === cat.key ? " active" : ""}`}
                onClick={() => setCategory(cat.key)}
              >
                {cat.name}
              </button>
            ))}
          </aside>

          {/* ARTICLE LIST */}
          <main className="kb-list-pane card">
            <h3>Articles ({visible.length})</h3>
            {visible.length === 0 ? (
              <EmptyState title="No matching articles" detail="Try adjusting your category or search term." />
            ) : (
              <div className="kb-item-stack">
                {visible.map((article) => (
                  <button
                    key={article.id}
                    className={`kb-item-card${active?.id === article.id ? " active" : ""}`}
                    onClick={() => void open(article.id)}
                  >
                    <div className="kb-item-title">{article.title}</div>
                    <div className="kb-item-summary muted text-xs">{article.summary}</div>
                    <div className="kb-item-meta mono text-xs mt-1">
                      <span className="chip chip-sm">{article.category}</span> · {article.id}
                    </div>
                  </button>
                ))}
              </div>
            )}
          </main>

          {/* ARTICLE DETAIL VIEW */}
          <aside className="kb-detail-pane card">
            {active ? (
              <article className="kb-article-doc">
                <div className="border-b pb-3 mb-3">
                  <h2 className="text-lg font-bold">{active.title}</h2>
                  <div className="chip mt-1 mono">{active.category}</div>
                </div>

                <div className="kb-article-body text-sm leading-relaxed">
                  {active.body && active.body.length > 0 ? (
                    active.body.map((para, i) => <p key={i} className="mb-3">{para}</p>)
                  ) : (
                    <p>{active.summary}</p>
                  )}
                </div>

                {active.references && active.references.length > 0 && (
                  <div className="mt-4 border-t pt-3">
                    <h4 className="stat-label mb-2">References & Standards</h4>
                    <ul className="ref-list text-xs">
                      {active.references.map((r) => (
                        <li key={r} className="mono">
                          {r}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {relatedArticles.length > 0 && (
                  <div className="mt-4 border-t pt-3">
                    <h4 className="stat-label mb-2">Related Knowledge Articles</h4>
                    <div className="related-links">
                      {relatedArticles.map((ra) => (
                        <button key={ra.id} className="btn-link block text-xs mb-1" onClick={() => void open(ra.id)}>
                          → {ra.title}
                        </button>
                      ))}
                    </div>
                  </div>
                )}
              </article>
            ) : (
              <EmptyState title="Select an article" detail="Click any article from the list to read its content." />
            )}
          </aside>
        </div>
      )}
    </div>
  );
}