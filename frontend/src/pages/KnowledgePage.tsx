import { useCallback, useEffect, useState } from "react";
import { KnowledgeArticle, KnowledgeCategory, fetchKnowledge, fetchKnowledgeArticle } from "../api";
import { PageHeader } from "../components/PageHeader";
import EmptyState from "../components/EmptyState";

export default function KnowledgePage() {
  const [categories, setCategories] = useState<KnowledgeCategory[]>([]);
  const [articles, setArticles] = useState<KnowledgeArticle[]>([]);
  const [active, setActive] = useState<KnowledgeArticle | null>(null);
  const [category, setCategory] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setError(null);
    try {
      const catalog = await fetchKnowledge();
      setCategories(catalog.categories);
      setArticles(catalog.articles);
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

  const visible =
    category === null
      ? articles
      : articles.filter((a) => a.category === category);

  return (
    <div className="page">
      <PageHeader title="Knowledge Base" subtitle="Structured intelligence playbooks and references" />

      {error && <div className="banner error">Error: {error}</div>}
      {loading && <div className="banner">Loading…</div>}

      {!loading && (
        <div className="kb-layout">
          <div className="kb-side">
            <button
              className={`kb-cat${category === null ? " active" : ""}`}
              onClick={() => setCategory(null)}
            >
              All ({articles.length})
            </button>
            {categories.map((cat) => (
              <button
                key={cat.key}
                className={`kb-cat${category === cat.key ? " active" : ""}`}
                onClick={() => setCategory(cat.key)}
              >
                {cat.name} ({cat.count ?? "?"})
              </button>
            ))}
          </div>

          <div className="kb-list">
            {visible.length === 0 && (
              <EmptyState title="No articles" detail="This category has no articles yet." />
            )}
            {visible.map((article) => (
              <button key={article.id} className="kb-item" onClick={() => void open(article.id)}>
                <div className="kb-item-title">{article.title}</div>
                <div className="kb-item-summary muted">{article.summary}</div>
                <div className="kb-item-meta mono">{article.category} · {article.id}</div>
              </button>
            ))}
          </div>

          <div className="kb-detail">
            {active ? (
              <article className="kb-article">
                <h3>{active.title}</h3>
                <div className="chip">{active.category}</div>
                {active.body?.map((para, i) => <p key={i}>{para}</p>)}
                {active.references && active.references.length > 0 && (
                  <>
                    <h4 className="section-h">References</h4>
                    <ul className="ref-list">
                      {active.references.map((r) => (
                        <li key={r} className="mono">
                          {r}
                        </li>
                      ))}
                    </ul>
                  </>
                )}
              </article>
            ) : (
              <EmptyState title="Select an article" detail="Choose an article from the list to read it." />
            )}
          </div>
        </div>
      )}
    </div>
  );
}