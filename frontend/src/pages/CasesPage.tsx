import { FormEvent, useCallback, useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Case, addCaseItem, createCase, fetchCases, updateCaseStatus } from "../api";
import { PageHeader } from "../components/PageHeader";
import { StatusBadge } from "../components/Badges";
import EmptyState from "../components/EmptyState";
import { Card } from "../components/Card";

const STATUSES = ["OPEN", "IN_PROGRESS", "RESOLVED", "CLOSED"];

export default function CasesPage() {
  const navigate = useNavigate();
  const [cases, setCases] = useState<Case[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [selected, setSelected] = useState<Case | null>(null);
  const [itemType, setItemType] = useState("ioc");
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
        const updated = await fetchCases();
        setCases(updated);
        setSelected(updated.find((c) => c.id === id) ?? null);
      } catch (err) {
        setError(err instanceof Error ? err.message : "failed to update case");
      }
    },
    [],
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

  const statusCounts = cases.reduce(
    (acc, c) => {
      const st = c.status || "OPEN";
      acc[st] = (acc[st] || 0) + 1;
      return acc;
    },
    { OPEN: 0, IN_PROGRESS: 0, RESOLVED: 0, CLOSED: 0 } as Record<string, number>,
  );

  return (
    <div className="page page-wide">
      <PageHeader title="Case Management Workspace" subtitle="Track end-to-end incident investigations, linked IOC evidence, and analyst notes" />

      {error && <div className="banner error">Error: {error}</div>}
      {loading && <div className="banner">Loading case files…</div>}

      {/* STATUS CARDS */}
      <div className="stats-grid small mb-4">
        <div className="stat">
          <div className="stat-label">Open Cases</div>
          <div className="stat-value accent">{statusCounts.OPEN}</div>
        </div>
        <div className="stat">
          <div className="stat-label">In Progress</div>
          <div className="stat-value" style={{ color: "#f59e0b" }}>{statusCounts.IN_PROGRESS}</div>
        </div>
        <div className="stat">
          <div className="stat-label">Resolved</div>
          <div className="stat-value" style={{ color: "#10b981" }}>{statusCounts.RESOLVED}</div>
        </div>
        <div className="stat">
          <div className="stat-label">Closed</div>
          <div className="stat-value muted">{statusCounts.CLOSED}</div>
        </div>
      </div>

      {/* CREATE NEW CASE FORM */}
      <Card title="Open New Investigation Case" className="mb-4">
        <form className="create-form" onSubmit={onCreate}>
          <input
            className="search-input"
            placeholder="Case Title (e.g. Investigation into Phishing Campaign)"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
          />
          <input
            className="search-input"
            placeholder="Case Summary / Initial Assessment (optional)"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
          <button className="btn-primary" type="submit" disabled={!title.trim()}>
            + Open Case
          </button>
        </form>
      </Card>

      <div className="cases-workspace-grid">
        {/* MAIN CASE TABLE */}
        <Card title={`Case Ledger (${cases.length})`} className="cases-list-card span-2">
          {!loading && cases.length === 0 && (
            <EmptyState title="No active cases" detail="Create a new case to begin tracking an investigation." />
          )}
          {cases.length > 0 && (
            <table className="findings-table">
              <thead>
                <tr>
                  <th>Case ID</th>
                  <th>Title</th>
                  <th>Analyst</th>
                  <th>Status</th>
                  <th>Created</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {cases.map((c) => (
                  <tr key={c.id} className={selected?.id === c.id ? "row-selected" : ""}>
                    <td className="mono font-bold">#CASE-{c.id}</td>
                    <td className="font-bold">{c.title}</td>
                    <td>{c.analyst}</td>
                    <td>
                      <StatusBadge status={c.status} />
                    </td>
                    <td className="muted text-xs">{new Date(c.created_at).toLocaleDateString()}</td>
                    <td>
                      <button className="btn-link" onClick={() => setSelected(c)}>
                        Open Workspace →
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>

        {/* CASE DETAIL WORKSPACE */}
        {selected && (
          <Card title={`Case Detail: #CASE-${selected.id}`} className="case-detail-card span-3 mt-4">
            <div className="flex justify-between align-start border-b pb-3 mb-3">
              <div>
                <h2 className="text-xl font-bold">{selected.title}</h2>
                <div className="muted text-xs">Assigned Analyst: {selected.analyst} · Opened: {new Date(selected.created_at).toLocaleString()}</div>
              </div>
              <div className="btn-row">
                <span className="stat-label mr-2">Change Status:</span>
                {STATUSES.map((st) => (
                  <button
                    key={st}
                    className={`btn-chip text-xs${selected.status === st ? " active" : ""}`}
                    onClick={() => void onStatus(selected.id, st)}
                  >
                    {st}
                  </button>
                ))}
              </div>
            </div>

            {selected.description && (
              <div className="mb-4">
                <h4 className="stat-label mb-1">Description & Initial Scope</h4>
                <p className="text-sm bg-panel-2 p-3 rounded">{selected.description}</p>
              </div>
            )}

            {/* ADD EVIDENCE / LINKED ITEMS */}
            <div className="mb-4">
              <h4 className="stat-label mb-2">Evidence Locker ({selected.items?.length ?? 0} items)</h4>
              <form className="create-form mb-3" onSubmit={onAddItem}>
                <select className="search-input" value={itemType} onChange={(e) => setItemType(e.target.value)}>
                  <option value="ioc">IOC Indicator</option>
                  <option value="finding">Finding ID</option>
                  <option value="alert">Alert ID</option>
                  <option value="note">Analyst Note</option>
                </select>
                <input
                  className="search-input"
                  placeholder="Item reference value (e.g. 9.9.9.9 or finding ID)"
                  value={itemRef}
                  onChange={(e) => setItemRef(e.target.value)}
                />
                <button className="btn-primary" type="submit" disabled={!itemRef.trim()}>
                  + Attach Item
                </button>
              </form>

              {selected.items && selected.items.length > 0 ? (
                <table className="findings-table">
                  <thead>
                    <tr>
                      <th>Type</th>
                      <th>Reference</th>
                      <th>Attached Date</th>
                    </tr>
                  </thead>
                  <tbody>
                    {selected.items.map((item) => (
                      <tr key={item.id}>
                        <td>
                          <span className="chip mono">{item.item_type}</span>
                        </td>
                        <td className="mono font-bold">
                          {item.item_type === "ioc" ? (
                            <Link to={`/ioc/indicator/${encodeURIComponent(item.item_ref)}`} className="btn-link">
                              {item.item_ref} ↗
                            </Link>
                          ) : (
                            item.item_ref
                          )}
                        </td>
                        <td className="muted text-xs">{new Date(item.created_at).toLocaleString()}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <EmptyState title="No items attached" detail="Attach IOCs, findings, or notes to this case locker." />
              )}
            </div>

            <div className="btn-row border-t pt-3">
              <button
                className="btn-primary"
                onClick={() => navigate(`/reports?case_id=${selected.id}`)}
              >
                Generate Case Report →
              </button>
              <button className="btn-secondary" onClick={() => setSelected(null)}>
                Close Workspace
              </button>
            </div>
          </Card>
        )}
      </div>
    </div>
  );
}