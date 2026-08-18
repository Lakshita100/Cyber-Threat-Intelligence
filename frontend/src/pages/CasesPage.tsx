import { FormEvent, useCallback, useEffect, useState } from "react";
import { Case, addCaseItem, createCase, fetchCases, updateCaseStatus } from "../api";
import { PageHeader } from "../components/PageHeader";
import { StatusBadge } from "../components/Badges";
import EmptyState from "../components/EmptyState";

const STATUSES = ["OPEN", "IN_PROGRESS", "RESOLVED", "CLOSED"];

export default function CasesPage() {
  const [cases, setCases] = useState<Case[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [selected, setSelected] = useState<Case | null>(null);
  const [itemType, setItemType] = useState("finding");
  const [itemRef, setItemRef] = useState("");

  const load = useCallback(async () => {
    setError(null);
    try {
      setCases(await fetchCases());
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load cases");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const onCreate = useCallback(
    async (e: FormEvent) => {
      e.preventDefault();
      if (!title.trim()) return;
      setError(null);
      try {
        await createCase(title.trim(), description.trim());
        setTitle("");
        setDescription("");
        await load();
      } catch (err) {
        setError(err instanceof Error ? err.message : "failed to create case");
      }
    },
    [title, description, load],
  );

  const onStatus = useCallback(
    async (id: number, status: string) => {
      setError(null);
      try {
        await updateCaseStatus(id, status);
        setSelected(null);
        await load();
      } catch (err) {
        setError(err instanceof Error ? err.message : "failed to update case");
      }
    },
    [load],
  );

  const onAddItem = useCallback(
    async (e: FormEvent) => {
      e.preventDefault();
      if (!selected || !itemRef.trim()) return;
      setError(null);
      try {
        await addCaseItem(selected.id, itemType, itemRef.trim());
        setItemRef("");
        const updated = await fetchCases();
        const found = updated.find((c) => c.id === selected.id) ?? null;
        setSelected(found);
        setCases(updated);
      } catch (err) {
        setError(err instanceof Error ? err.message : "failed to add item");
      }
    },
    [selected, itemType, itemRef],
  );

  return (
    <div className="page">
      <PageHeader title="Cases" subtitle="Track investigations end-to-end" />

      {error && <div className="banner error">Error: {error}</div>}
      {loading && <div className="banner">Loading cases…</div>}

      <form className="create-form" onSubmit={onCreate}>
        <input
          className="search-input"
          placeholder="New case title"
          value={title}
          onChange={(e) => setTitle(e.target.value)}
        />
        <input
          className="search-input"
          placeholder="Description (optional)"
          value={description}
          onChange={(e) => setDescription(e.target.value)}
        />
        <button className="btn-primary" type="submit" disabled={!title.trim()}>
          Create case
        </button>
      </form>

      <div className="case-grid">
        {!loading && cases.length === 0 && (
          <EmptyState title="No cases" detail="Create a case to track an investigation." />
        )}
        {cases.map((c) => (
          <button
            key={c.id}
            className={`case-card${selected?.id === c.id ? " active" : ""}`}
            onClick={() => setSelected(c)}
          >
            <div className="case-title">{c.title}</div>
            <div className="case-meta muted">
              {c.analyst} · {new Date(c.created_at).toLocaleDateString()}
            </div>
            <div className="case-status">
              <StatusBadge status={c.status} />
            </div>
          </button>
        ))}
      </div>

      {selected && (
        <div className="case-detail card">
          <h3>{selected.title}</h3>
          <p className="muted">{selected.description || "No description."}</p>
          <div className="chip-row">
            {STATUSES.map((s) => (
              <button key={s} className="btn-link" onClick={() => void onStatus(selected.id, s)}>
                {selected.status === s ? `✓ ${s}` : `set ${s}`}
              </button>
            ))}
          </div>

          <h4 className="section-h">Items</h4>
          <form className="create-form" onSubmit={onAddItem}>
            <select className="search-input" value={itemType} onChange={(e) => setItemType(e.target.value)}>
              <option value="finding">finding</option>
              <option value="ioc">ioc</option>
              <option value="url">url</option>
              <option value="source">source</option>
              <option value="case">case</option>
            </select>
            <input
              className="search-input"
              placeholder="item reference (e.g. 139 or 9[.]9[.]9[.]9)"
              value={itemRef}
              onChange={(e) => setItemRef(e.target.value)}
            />
            <button className="btn-primary" type="submit" disabled={!itemRef.trim()}>
              Add
            </button>
          </form>

          {selected.items && selected.items.length > 0 && (
            <ul className="ref-list">
              {selected.items.map((item) => (
                <li key={item.id} className="mono">
                  [{item.item_type}] {item.item_ref} {item.note ? `· ${item.note}` : ""}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}