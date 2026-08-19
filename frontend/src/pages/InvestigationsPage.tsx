import { FormEvent, useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Investigation,
  createInvestigation,
  fetchInvestigation,
  fetchInvestigations,
} from "../api";
import { PageHeader } from "../components/PageHeader";
import EmptyState from "../components/EmptyState";
import { Card } from "../components/Card";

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
      const invs = await fetchInvestigations();
      setItems(invs);
      if (invs.length > 0 && selectedId === null) {
        setSelectedId(invs[0].id);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load investigations");
    } finally {
      setLoading(false);
    }
  }, [selectedId]);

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
    <div className="page page-wide">
      <PageHeader
        title="Saved Investigations Workspace"
        subtitle="Preserved analyst investigations, threat evidence snapshots & graph correlations"
      />

      {error && <div className="banner error">Error: {error}</div>}
      {loading && <div className="banner">Loading saved investigations…</div>}

      {/* CREATE NEW INVESTIGATION FORM */}
      <Card title="Save New IOC Investigation Workspace" className="mb-4">
        <form className="create-form" onSubmit={onCreate}>
          <input
            className="search-input"
            placeholder="Investigation Title (e.g. Cobalt Strike C2 IP Assessment)"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
          />
          <input
            className="search-input"
            placeholder="IOC Type (ipv4, domain, cve...)"
            value={iocType}
            onChange={(e) => setIocType(e.target.value)}
          />
          <input
            className="search-input"
            placeholder="IOC Value (e.g. 9.9.9.9)"
            value={iocValue}
            onChange={(e) => setIocValue(e.target.value)}
          />
          <input
            className="search-input"
            placeholder="Analyst Notes / Assessment Summary"
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
          />
          <button className="btn-primary" type="submit" disabled={!title.trim()}>
            + Save Investigation
          </button>
        </form>
      </Card>

      <div className="investigation-workspace-grid">
        {/* MASTER LIST */}
        <Card title={`Saved Ledger (${items.length})`} className="inv-list-card span-1">
          {!loading && items.length === 0 && (
            <EmptyState title="No investigations" detail="Save an IOC investigation workspace to revisit it." />
          )}
          <div className="case-grid vertical">
            {items.map((inv) => (
              <button
                key={inv.id}
                className={`case-card${selectedId === inv.id ? " active" : ""}`}
                onClick={() => setSelectedId(inv.id)}
              >
                <div className="case-title font-bold">{inv.title}</div>
                <div className="case-meta muted mono text-xs mt-1">
                  {inv.ioc_type && inv.ioc_value ? `${inv.ioc_type}:${inv.ioc_value}` : "No linked IOC"} · {inv.analyst}
                </div>
              </button>
            ))}
          </div>
        </Card>

        {/* DETAIL VIEW */}
        <Card title="Investigation Workspace Detail" className="inv-detail-card span-2">
          {detail ? (
            <div className="case-detail-content">
              <div className="flex justify-between align-start border-b pb-3 mb-3">
                <div>
                  <h2 className="text-xl font-bold">{detail.title}</h2>
                  <div className="muted text-xs">Analyst: {detail.analyst} · Created: {new Date(detail.created_at).toLocaleString()}</div>
                </div>
                {detail.ioc_type && detail.ioc_value && (
                  <Link
                    className="btn-primary text-xs"
                    to={`/ioc/${encodeURIComponent(detail.ioc_type)}/${encodeURIComponent(detail.ioc_value)}`}
                  >
                    Open Live IOC Workspace →
                  </Link>
                )}
              </div>

              {detail.ioc_type && detail.ioc_value && (
                <div className="mb-4">
                  <h4 className="stat-label mb-1">Target Indicator</h4>
                  <div className="chip-row">
                    <span className="chip mono font-bold" style={{ fontSize: 14 }}>
                      {detail.ioc_type}: {detail.ioc_value}
                    </span>
                  </div>
                </div>
              )}

              {detail.notes && (
                <div className="mb-4">
                  <h4 className="stat-label mb-1">Analyst Findings & Notes</h4>
                  <p className="text-sm bg-panel-2 p-3 rounded">{detail.notes}</p>
                </div>
              )}

              <div className="grid grid-cols-2 gap-4 mt-4 border-t pt-3">
                <div>
                  <h4 className="stat-label mb-2">Relationship Graph</h4>
                  {detail.ioc_type && detail.ioc_value ? (
                    <Link
                      className="btn-secondary block text-center text-xs p-2 rounded"
                      to={`/graph/${encodeURIComponent(detail.ioc_type)}/${encodeURIComponent(detail.ioc_value)}`}
                    >
                      View Centered Neo4j Graph →
                    </Link>
                  ) : (
                    <p className="muted text-xs">No graph link attached.</p>
                  )}
                </div>

                <div>
                  <h4 className="stat-label mb-2">Evidence Report</h4>
                  {detail.ioc_type && detail.ioc_value ? (
                    <Link
                      className="btn-secondary block text-center text-xs p-2 rounded"
                      to={`/reports?ioc_type=${encodeURIComponent(detail.ioc_type)}&ioc_value=${encodeURIComponent(detail.ioc_value)}`}
                    >
                      Generate Evidence Report →
                    </Link>
                  ) : (
                    <p className="muted text-xs">No report link attached.</p>
                  )}
                </div>
              </div>
            </div>
          ) : (
            <EmptyState title="Select an investigation" detail="Click an investigation from the left ledger." />
          )}
        </Card>
      </div>
    </div>
  );
}