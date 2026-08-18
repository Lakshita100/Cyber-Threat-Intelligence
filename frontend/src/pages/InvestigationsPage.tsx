import { FormEvent, useCallback, useEffect, useState } from "react";
import {
  Investigation,
  createInvestigation,
  fetchInvestigation,
  fetchInvestigations,
} from "../api";
import { PageHeader } from "../components/PageHeader";
import EmptyState from "../components/EmptyState";

export default function InvestigationsPage() {
  const [items, setItems] = useState<Investigation[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [title, setTitle] = useState("");
  const [iocType, setIocType] = useState("");
  const [iocValue, setIocValue] = useState("");
  const [notes, setNotes] = useState("");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [detail, setDetail] = useState<Investigation | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      setItems(await fetchInvestigations());
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load investigations");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (selectedId === null) {
      setDetail(null);
      return;
    }
    fetchInvestigation(selectedId)
      .then(setDetail)
      .catch((e) => setError(e instanceof Error ? e.message : "failed to load investigation"));
  }, [selectedId]);

  const onCreate = useCallback(
    async (e: FormEvent) => {
      e.preventDefault();
      if (!title.trim()) return;
      setError(null);
      try {
        const created = await createInvestigation(title.trim(), {
          ioc_type: iocType.trim() || undefined,
          ioc_value: iocValue.trim() || undefined,
          notes: notes.trim(),
        });
        setTitle("");
        setIocType("");
        setIocValue("");
        setNotes("");
        setSelectedId(created.id);
        await load();
      } catch (err) {
        setError(err instanceof Error ? err.message : "failed to create investigation");
      }
    },
    [title, iocType, iocValue, notes, load],
  );

  return (
    <div className="page">
      <PageHeader
        title="Investigations"
        subtitle="Saved, reusable IOC investigations"
      />

      {error && <div className="banner error">Error: {error}</div>}
      {loading && <div className="banner">Loading…</div>}

      <form className="create-form" onSubmit={onCreate}>
        <input
          className="search-input"
          placeholder="Investigation title"
          value={title}
          onChange={(e) => setTitle(e.target.value)}
        />
        <input
          className="search-input"
          placeholder="IOC type (ipv4, domain, cve…)"
          value={iocType}
          onChange={(e) => setIocType(e.target.value)}
        />
        <input
          className="search-input"
          placeholder="IOC value"
          value={iocValue}
          onChange={(e) => setIocValue(e.target.value)}
        />
        <input
          className="search-input"
          placeholder="Notes"
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
        />
        <button className="btn-primary" type="submit" disabled={!title.trim()}>
          Save investigation
        </button>
      </form>

      <div className="case-grid">
        {!loading && items.length === 0 && (
          <EmptyState title="No investigations" detail="Save an IOC investigation to revisit it." />
        )}
        {items.map((inv) => (
          <button
            key={inv.id}
            className={`case-card${selectedId === inv.id ? " active" : ""}`}
            onClick={() => setSelectedId(inv.id)}
          >
            <div className="case-title">{inv.title}</div>
            <div className="case-meta muted mono">
              {inv.ioc_type ? `${inv.ioc_type}:${inv.ioc_value}` : "no IOC"} · {inv.analyst}
            </div>
          </button>
        ))}
      </div>

      {detail && (
        <div className="case-detail card">
          <h3>{detail.title}</h3>
          {detail.ioc_type && (
            <div className="chip-row">
              <span className="chip mono">
                {detail.ioc_type}: {detail.ioc_value}
              </span>
            </div>
          )}
          {detail.notes && <p className="muted">{detail.notes}</p>}
          <div className="detail-grid">
            <div className="detail-field">
              <span className="detail-label">Analyst</span>
              <span>{detail.analyst}</span>
            </div>
            <div className="detail-field">
              <span className="detail-label">Created</span>
              <span>{new Date(detail.created_at).toLocaleString()}</span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}