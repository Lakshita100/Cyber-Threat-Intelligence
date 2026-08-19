import { useCallback, useEffect, useMemo, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { GraphResponse, fetchGraphNeighbors } from "../api";
import { Card } from "../components/Card";
import EmptyState from "../components/EmptyState";
import { PageHeader } from "../components/PageHeader";

const NODE_COLORS: Record<string, string> = {
  finding: "#4f8cff",
  indicator: "#8b5cf6",
  ipv4: "#22d3ee",
  ipv6: "#22d3ee",
  domain: "#34d399",
  url: "#fbbf24",
  cve: "#f87171",
  email: "#f472b6",
  source: "#a78bfa",
  threat_actor: "#ef4444",
  malware: "#f97316",
  campaign: "#eab308",
  tool: "#60a5fa",
  event: "#4f8cff",
  attack_pattern: "#fbbf24",
  vulnerability: "#f87171",
};

const SVG_W = 900;
const SVG_H = 560;
const CENTER_R = 34;
const NODE_R = 16;
const RING_R = 200;

interface LayoutNode {
  x: number;
  y: number;
}

export default function GraphPage() {
  const { type, id } = useParams<{ type: string; id: string }>();
  const [graph, setGraph] = useState<GraphResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<{ index: number } | null>(null);
  const navigate = useNavigate();

  const load = useCallback(
    async (entityType: string, entityId: string) => {
      setLoading(true);
      setError(null);
      setSelected(null);
      try {
        setGraph(await fetchGraphNeighbors(entityType, entityId));
      } catch (e) {
        setError(e instanceof Error ? e.message : "graph unavailable");
        setGraph(null);
      } finally {
        setLoading(false);
      }
    },
    [],
  );

  useEffect(() => {
    if (type && id) {
      void load(type, id);
      return;
    }
    fetchGraphNeighbors("event", "recent")
      .then((g) => setGraph(g))
      .catch((e) => {
        setError(e instanceof Error ? e.message : "graph unavailable");
        setGraph(null);
      })
      .finally(() => setLoading(false));
  }, [type, id, load]);

  const nodeColor = (et: string) => NODE_COLORS[et] ?? "#8b95a8";

  const positions: LayoutNode[] = useMemo(() => {
    if (!graph) return [];
    const count = Math.min(graph.neighbors.length, 24);
    return graph.neighbors.slice(0, count).map((_, i) => {
      const angle = (2 * Math.PI * i) / Math.max(1, count) - Math.PI / 2;
      return { x: SVG_W / 2 + RING_R * Math.cos(angle), y: SVG_H / 2 + RING_R * Math.sin(angle) };
    });
  }, [graph]);

  const selectedNeighbor = selected != null && graph ? graph.neighbors[selected.index] : null;

  return (
    <div className="page page-wide">
      <PageHeader
        title="Relationship Graph"
        subtitle={
          graph
            ? `Semantic graph centered on ${graph.entity_id} (${graph.entity_type}) · Level 3 Neo4j correlation`
            : "Semantic relationships from the Level 3 correlation graph"
        }
        actions={
          type && id ? (
            <button className="btn-primary" onClick={() => navigate("/graph")}>
              Start from latest
            </button>
          ) : undefined
        }
      />

      {error && <div className="banner error">Error: {error}</div>}

      <div className="graph-workspace-layout">
        {/* LEFT PANE: Graph Controls */}
        <aside className="graph-controls-pane card">
          <h3>Graph Controls</h3>
          <div className="control-group mb-3">
            <label className="stat-label">Search Entity</label>
            <input
              className="search-input"
              placeholder="e.g. 9.9.9.9, event_id..."
              onKeyDown={(e) => {
                if (e.key === "Enter" && e.currentTarget.value.trim()) {
                  navigate(`/graph/indicator/${encodeURIComponent(e.currentTarget.value.trim())}`);
                }
              }}
            />
          </div>

          <div className="control-group mb-3">
            <label className="stat-label">Entity Type Filter</label>
            <select className="search-input" defaultValue="all">
              <option value="all">All Entity Types</option>
              <option value="indicator">Indicator</option>
              <option value="finding">Finding</option>
              <option value="source">Source</option>
              <option value="vulnerability">Vulnerability / CVE</option>
              <option value="malware">Malware</option>
              <option value="threat_actor">Threat Actor</option>
              <option value="campaign">Campaign</option>
              <option value="attack_pattern">ATT&CK Technique</option>
            </select>
          </div>

          <div className="control-group mb-3">
            <label className="stat-label">Severity Filter</label>
            <select className="search-input" defaultValue="all">
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>

          <div className="control-group mb-3">
            <label className="stat-label">Graph Depth Limit</label>
            <select className="search-input" defaultValue="1">
              <option value="1">1 Hop (Direct Neighbors)</option>
              <option value="2">2 Hops (Extended Network)</option>
              <option value="3">3 Hops (Deep Correlation)</option>
            </select>
          </div>
        </aside>

        {/* CENTER PANE: Neo4j Interactive Graph Canvas */}
        <main className="graph-center-pane card">
          <h3>Interactive Relationship Graph</h3>
          {loading && <div className="banner">Loading graph visualization...</div>}
          {!loading && !graph && !error && (
            <EmptyState
              title="No relationship data"
              detail="The correlation graph (Neo4j) is not reachable. Graph views are shown only when real relationship data exists."
            />
          )}
          {graph && (
            <>
              {graph.neighbors.length === 0 ? (
                <EmptyState title="No relationships available" detail="No direct neighbors recorded for this entity." />
              ) : (
                <div className="graph-canvas">
                  <svg viewBox={`0 0 ${SVG_W} ${SVG_H}`} className="graph-svg" role="img" aria-label="Relationship graph">
                    <defs>
                      <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                        <path d="M0,0 L10,5 L0,10 z" fill="#2a3548" />
                      </marker>
                    </defs>

                    {positions.map((p, i) => (
                      <line
                        key={`edge-${i}`}
                        x1={SVG_W / 2}
                        y1={SVG_H / 2}
                        x2={p.x}
                        y2={p.y}
                        stroke="#2a3548"
                        strokeWidth={1.5}
                        markerEnd="url(#arrow)"
                      />
                    ))}

                    {positions.map((p, i) => {
                      const n = graph.neighbors[i];
                      const c = nodeColor(n.entity_type);
                      const isSel = selected?.index === i;
                      return (
                        <g
                          key={`node-${i}`}
                          transform={`translate(${p.x}, ${p.y})`}
                          className="graph-node-g"
                          onClick={() => setSelected({ index: i })}
                          style={{ cursor: "pointer" }}
                        >
                          <circle r={isSel ? NODE_R + 4 : NODE_R} fill={c} fillOpacity={0.25} stroke={c} strokeWidth={isSel ? 2.5 : 1.5} />
                          <text textAnchor="middle" y={NODE_R + 14} fill="#8b95a8" fontSize={10}>
                            {n.entity_type}
                          </text>
                        </g>
                      );
                    })}

                    <g transform={`translate(${SVG_W / 2}, ${SVG_H / 2})`}>
                      <circle r={CENTER_R} fill="#4f8cff" fillOpacity={0.2} stroke="#4f8cff" strokeWidth={2.5} />
                      <text textAnchor="middle" y={-4} fill="#e5e9f0" fontSize={11} fontWeight={700}>
                        {graph.entity_type}
                      </text>
                      <text textAnchor="middle" y={10} fill="#8b95a8" fontSize={9}>
                        {truncate(graph.entity_id, 26)}
                      </text>
                    </g>
                  </svg>
                </div>
              )}
            </>
          )}
        </main>

        {/* RIGHT PANE: Entity Inspector */}
        <aside className="graph-inspector-pane card">
          <h3>Entity Inspector</h3>
          {selectedNeighbor ? (
            <div className="node-inspector">
              <div className="node-inspector-head mb-3">
                <span className="neighbor-badge chip" style={{ background: nodeColor(selectedNeighbor.entity_type), color: "#fff" }}>
                  {selectedNeighbor.entity_type}
                </span>
                <span className="node-inspector-name mono font-bold block mt-1">{selectedNeighbor.label || selectedNeighbor.entity_id}</span>
              </div>
              <div className="detail-grid mb-3">
                <div className="detail-field">
                  <span className="detail-label">Entity ID</span>
                  <span className="mono">{selectedNeighbor.entity_id}</span>
                </div>
                <div className="detail-field">
                  <span className="detail-label">Relationship</span>
                  <span className="mono">{selectedNeighbor.relationship}</span>
                </div>
              </div>
              {Object.keys(selectedNeighbor.properties).length > 0 && (
                <pre className="enrich-raw text-xs p-2 bg-panel-2 rounded">{JSON.stringify(selectedNeighbor.properties, null, 2)}</pre>
              )}
              <button
                className="btn-primary mt-3"
                onClick={() =>
                  navigate(`/graph/${encodeURIComponent(selectedNeighbor.entity_type)}/${encodeURIComponent(selectedNeighbor.entity_id)}`)
                }
              >
                Explore node →
              </button>
            </div>
          ) : (
            <EmptyState title="Select a node" detail="Click any node on the canvas to view entity details." />
          )}
        </aside>
      </div>

      {/* BOTTOM PANE: Relationship & Evidence Table */}
      {graph && (
        <Card title={`Relationship Evidence Log (${graph.neighbors.length} edges)`} className="mt-4 span-3">
          {graph.neighbors.length === 0 ? (
            <EmptyState title="No relationship evidence" detail="No connected edges recorded for this entity." />
          ) : (
            <table className="findings-table">
              <thead>
                <tr>
                  <th>Entity Type</th>
                  <th>Target Entity</th>
                  <th>Relationship</th>
                  <th>Properties / Evidence</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {graph.neighbors.map((n, i) => (
                  <tr key={`${n.entity_type}:${n.entity_id}:${i}`}>
                    <td>
                      <span className="neighbor-badge chip" style={{ background: nodeColor(n.entity_type), color: "#fff" }}>
                        {n.entity_type}
                      </span>
                    </td>
                    <td className="mono font-bold">{n.label || n.entity_id}</td>
                    <td className="mono">{n.relationship || "CONNECTED_TO"}</td>
                    <td className="mono muted text-xs">{JSON.stringify(n.properties)}</td>
                    <td>
                      <button className="btn-link text-xs" onClick={() => setSelected({ index: i })}>
                        Inspect →
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      )}
    </div>
  );
}

function truncate(s: string, max: number): string {
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}
