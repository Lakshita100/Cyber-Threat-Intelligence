import { ReactNode, useCallback, useEffect, useMemo, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { KnowledgeArticle, fetchKnowledge } from "../api";
import { PageHeader } from "../components/PageHeader";

function inline(text: string): ReactNode[] {
  const parts = text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return parts.map((part, idx) => {
    if (part.startsWith("**") && part.endsWith("**") && part.length > 4) {
      return <strong key={idx}>{part.slice(2, -2)}</strong>;
    }
    if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
      return <code key={idx}>{part.slice(1, -1)}</code>;
    }
    return part;
  });
}

function renderBody(body: string): ReactNode[] {
  const blocks: ReactNode[] = [];
  const lines = body.split("\n");
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed) {
      i++;
      continue;
    }
    if (trimmed.startsWith("## ")) {
      blocks.push(
        <h3 className="kb-section-title" key={i}>
          {inline(trimmed.slice(3))}
        </h3>
      );
      i++;
      continue;
    }
    if (trimmed.startsWith("- ")) {
      const items: string[] = [];
      while (i < lines.length && lines[i].trim().startsWith("- ")) {
        items.push(lines[i].trim().slice(2));
        i++;
      }
      blocks.push(
        <ul key={i}>
          {items.map((it, j) => (
            <li key={j}>{inline(it)}</li>
          ))}
        </ul>
      );
      continue;
    }
    if (/^\d+\.\s/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length && /^\d+\.\s/.test(lines[i].trim())) {
        items.push(lines[i].trim().replace(/^\d+\.\s/, ""));
        i++;
      }
      blocks.push(
        <ol key={i}>
          {items.map((it, j) => (
            <li key={j}>{inline(it)}</li>
          ))}
        </ol>
      );
      continue;
    }
    const paraLines: string[] = [];
    while (i < lines.length && lines[i].trim()) {
      paraLines.push(lines[i].trim());
      i++;
    }
    blocks.push(<p key={i}>{inline(paraLines.join(" "))}</p>);
  }
  return blocks;
}

export default function KnowledgePage() {
  const navigate = useNavigate();
  const { id } = useParams<{ id: string }>();

  const [articles, setArticles] = useState<KnowledgeArticle[]>([]);
  const [categories, setCategories] = useState<Array<{ key: string; name: string; count?: number }>>([]);
  const [category, setCategory] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [detailError, setDetailError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    setLoading(true);
    try {
      const catalog = await fetchKnowledge();
      setArticles(catalog.articles);
      setCategories(catalog.categories);
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load knowledge base");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const active = useMemo(
    () => (id ? articles.find((a) => a.id === id) ?? null : null),
    [articles, id]
  );

  useEffect(() => {
    if (id && !loading && articles.length > 0) {
      const found = articles.find((a) => a.id === id);
      setDetailError(found ? null : `Article "${id}" was not found in the knowledge base.`);
    }
  }, [id, articles, loading]);

  useEffect(() => {
    if (!loading && articles.length > 0 && !id) {
      navigate(`/knowledge/${articles[0].id}`, { replace: true });
    }
  }, [loading, articles, id, navigate]);

  const visible = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return articles.filter((a) => {
      const matchesCat = category === null || a.category === category;
      const matchesSearch =
        !q ||
        a.title.toLowerCase().includes(q) ||
        a.summary.toLowerCase().includes(q) ||
        a.category.toLowerCase().includes(q) ||
        (a.body ?? "").toLowerCase().includes(q);
      return matchesCat && matchesSearch;
    });
  }, [articles, category, searchQuery]);

  const relatedArticles = useMemo(
    () =>
      active ? articles.filter((a) => a.id !== active.id && a.category === active.category).slice(0, 3) : [],
    [articles, active]
  );

  const categoryName = useMemo(
    () => categories.find((c) => c.key === (active?.category ?? category))?.name ?? active?.category ?? null,
    [categories, active, category]
  );

  const clearSearch = () => setSearchQuery("");

  return (
    <div className="page page-wide">
      <PageHeader
        title="Knowledge Base"
        subtitle="Structured CTI playbooks, IOC formats, ATT&CK framework, risk scoring and operational guides"
      />

      {error && (
        <div className="banner error" role="alert">
          <span>Unable to load the knowledge base: {error}</span>
          <button className="btn-link" onClick={() => void load()}>
            Retry
          </button>
        </div>
      )}

      <div className="kb-search-row">
        <input
          className="search-input"
          type="search"
          aria-label="Search knowledge articles"
          placeholder="Search articles, topics, techniques, categories..."
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
        />
        {searchQuery && (
          <button className="kb-clear-btn" onClick={clearSearch} aria-label="Clear search">
            ✕
          </button>
        )}
      </div>

      <div className="kb-layout-grid">
        <aside className="kb-side card" aria-label="Knowledge categories">
          <h3 className="kb-pane-title">CATEGORIES</h3>
          <button
            className={`kb-cat-btn${category === null ? " active" : ""}`}
            onClick={() => setCategory(null)}
            aria-pressed={category === null}
          >
            <span>All Articles</span>
            <span className="kb-cat-count">{articles.length}</span>
          </button>
          {categories.map((cat) => (
            <button
              key={cat.key}
              className={`kb-cat-btn${category === cat.key ? " active" : ""}`}
              onClick={() => setCategory(cat.key)}
              aria-pressed={category === cat.key}
            >
              <span>{cat.name}</span>
              <span className="kb-cat-count">{cat.count ?? 0}</span>
            </button>
          ))}
        </aside>

        <main className="kb-list-pane card" aria-label="Knowledge articles">
          <h3 className="kb-pane-title">
            {category ? categoryName ?? "Articles" : "All Articles"}
            <span className="kb-pane-count">{visible.length}</span>
          </h3>

          {loading ? (
            <div className="kb-item-stack">
              {Array.from({ length: 5 }).map((_, i) => (
                <div className="kb-item-card kb-skeleton" key={i}>
                  <div className="skeleton-block" style={{ width: "80%" }} />
                  <div className="skeleton-block" style={{ width: "100%" }} />
                  <div className="skeleton-block" style={{ width: "40%" }} />
                </div>
              ))}
            </div>
          ) : articles.length === 0 ? (
            <div className="kb-empty">
              <p className="kb-empty-title">No knowledge articles found</p>
              <p className="kb-empty-detail">The knowledge base is currently empty. Check back later.</p>
            </div>
          ) : visible.length === 0 ? (
            <div className="kb-empty">
              <p className="kb-empty-title">No matching articles</p>
              <p className="kb-empty-detail">Try a different search term or category.</p>
            </div>
          ) : (
            <div className="kb-item-stack">
              {visible.map((article) => (
                <button
                  key={article.id}
                  className={`kb-item-card${active?.id === article.id ? " active" : ""}`}
                  onClick={() => navigate(`/knowledge/${article.id}`)}
                  aria-current={active?.id === article.id ? "true" : undefined}
                >
                  <div className="kb-item-title">{article.title}</div>
                  <div className="kb-item-summary">{article.summary}</div>
                  <div className="kb-item-meta">
                    <span className="chip chip-sm">{article.category}</span>
                    <span className="kb-item-id">{article.id}</span>
                  </div>
                </button>
              ))}
            </div>
          )}
        </main>

        <aside className="kb-detail-pane card" aria-label="Article detail">
          {loading ? (
            <div className="kb-article-doc">
              <div className="skeleton-block" style={{ width: "70%", height: 22 }} />
              <div className="skeleton-block" style={{ width: "30%", height: 18 }} />
              <div className="skeleton-block" style={{ width: "100%", height: 14 }} />
              <div className="skeleton-block" style={{ width: "100%", height: 14 }} />
              <div className="skeleton-block" style={{ width: "90%", height: 14 }} />
              <div className="skeleton-block" style={{ width: "100%", height: 14 }} />
              <div className="skeleton-block" style={{ width: "60%", height: 14 }} />
            </div>
          ) : detailError ? (
            <div className="kb-empty">
              <p className="kb-empty-title">{detailError}</p>
              <p className="kb-empty-detail">Select a valid article from the list.</p>
            </div>
          ) : active ? (
            <article className="kb-article-doc">
              <div className="kb-article-head">
                <h2 className="kb-article-title">{active.title}</h2>
                <div className="kb-article-meta">
                  <span className="chip chip-sm">{categoryName ?? active.category}</span>
                  <span className="kb-item-id mono">{active.id}</span>
                </div>
              </div>

              <p className="kb-article-summary">{active.summary}</p>

              <div className="kb-article-body">{active.body ? renderBody(active.body) : <p>{active.summary}</p>}</div>

              {active.references && active.references.length > 0 && (
                <div className="kb-refs">
                  <h4 className="kb-pane-title">REFERENCES & STANDARDS</h4>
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
                <div className="kb-related">
                  <h4 className="kb-pane-title">RELATED ARTICLES</h4>
                  <div className="related-links">
                    {relatedArticles.map((ra) => (
                      <button key={ra.id} className="btn-link" onClick={() => navigate(`/knowledge/${ra.id}`)}>
                        → {ra.title}
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </article>
          ) : (
            <div className="kb-empty">
              <p className="kb-empty-title">Select an article</p>
              <p className="kb-empty-detail">Click any article from the list to read its content.</p>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}