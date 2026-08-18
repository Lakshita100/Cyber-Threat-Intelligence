import { useCallback, useEffect, useState } from "react";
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
};

export default function GraphPage() {
  const { type, id } = useParams<{ type: string; id: string }>();
  const [graph, setGraph] = useState<GraphResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const navigate = useNavigate();

  const load = useCallback(
    async (entityType: string, entityId: string) => {
      setLoading(true);
      setError(null);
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

  // Start from the latest observation event if no node selected.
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

  return (
    <div className="page">
      <PageHeader
        title="Relationship Graph"
        subtitle={
          graph
            ? `Neighbors of ${graph.entity.name} (${graph.entity.entity_type})`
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
      {loading && <div className="banner">Loading graph…</div>}

      {!loading && !graph && !error && (
        <EmptyState
          title="No relationship data"
          detail="The correlation graph (Neo4j) is not reachable. Graph views are shown only when real relationship data exists."
        />
      )}

      {graph && (
        <div className="graph-layout">
          <Card title={`${graph.entity.name}`} className="graph-entity">
            <div className="graph-node-big" style={{ borderColor: nodeColor(graph.entity.entity_type) }}>
              <div className="graph-node-type">{graph.entity.entity_type}</div>
              <div className="graph-node-id mono">{graph.entity.entity_id}</div>
              <div className="graph-node-name">{graph.entity.name}</div>
            </div>
          </Card>

          <Card title={`${graph.neighbors.length} direct relationships`} className="span-2">
            {graph.neighbors.length === 0 ? (
              <EmptyState title="No neighbors" detail="This entity has no recorded relationships." />
            ) : (
              <div className="neighbor-list">
                {graph.neighbors.map((n, i) => (
                  <button
                    key={`${n.entity_type}:${n.entity_id}:${i}`}
                    className="neighbor-item"
                    onClick={() =>
                      navigate(
                        `/graph/${encodeURIComponent(n.entity_type)}/${encodeURIComponent(n.entity_id)}`,
                      )
                    }
                  >
                    <span className="neighbor-badge" style={{ background: nodeColor(n.entity_type) }}>
                      {n.entity_type}
                    </span>
                    <span className="neighbor-name mono">{n.name || n.entity_id}</span>
                    <span className="neighbor-rel muted">{n.relationship}</span>
                  </button>
                ))}
              </div>
            )}
          </Card>
        </div>
      )}
    </div>
  );
}