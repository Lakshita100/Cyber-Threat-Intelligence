import { StoryGraph, StoryGraphNode } from "../api";

const KIND_COLORS: Record<string, string> = {
  indicator: "#4f8cff",
  event: "#8b5cf6",
  source: "#22d3ee",
  vulnerability: "#f87171",
  technique: "#34d399",
};

type PositionedNode = StoryGraphNode & { x: number; y: number };

function layout(nodes: StoryGraphNode[]): PositionedNode[] {
  const cx = 200;
  const cy = 140;
  const r = Math.max(90, Math.min(118, 40 + nodes.length * 6));
  return nodes.map((n, i) => {
    const angle = (2 * Math.PI * i) / Math.max(1, nodes.length) - Math.PI / 2;
    return {
      ...n,
      x: cx + r * Math.cos(angle),
      y: cy + r * Math.sin(angle),
    };
  });
}

export default function StoryGraphView({ graph }: { graph: StoryGraph }) {
  if (!graph.available) {
    return (
      <div className="story-graph-empty">
        <div className="story-graph-note muted">{graph.note || "Graph enrichment unavailable."}</div>
      </div>
    );
  }
  if (graph.nodes.length === 0) {
    return (
      <div className="story-graph-empty">
        <div className="story-graph-note muted">No graph relationships available for this story.</div>
      </div>
    );
  }

  const positioned = layout(graph.nodes);
  const byId = new Map(positioned.map((n) => [n.id, n]));

  return (
    <div className="story-graph-wrap">
      <svg
        viewBox="0 0 400 280"
        width="100%"
        height="280"
        role="img"
        aria-label="Threat story relationship graph"
      >
        {graph.edges.map((e, i) => {
          const from = byId.get(e.from);
          const to = byId.get(e.to);
          if (!from || !to) return null;
          const confirmed = e.confidence === "CONFIRMED";
          return (
            <line
              key={i}
              x1={from.x}
              y1={from.y}
              x2={to.x}
              y2={to.y}
              stroke={confirmed ? "#4f8cff" : "#7c8aa0"}
              strokeWidth={confirmed ? 1.4 : 1}
              strokeDasharray={confirmed ? undefined : "3 3"}
              opacity={0.55}
            />
          );
        })}
        {positioned.map((n) => {
          const color = KIND_COLORS[n.kind] || "#4f8cff";
          const radius = n.kind === "indicator" ? 22 : 14;
          const label = n.label.length > 16 ? `${n.label.slice(0, 15)}…` : n.label;
          return (
            <g key={n.id}>
              <circle
                cx={n.x}
                cy={n.y}
                r={radius}
                fill={color}
                fillOpacity={0.22}
                stroke={color}
                strokeWidth={1.5}
              />
              <text
                x={n.x}
                y={n.y + 3}
                textAnchor="middle"
                fontSize={n.kind === "indicator" ? 9 : 7}
                fill="#e7ecfa"
                style={{ pointerEvents: "none" }}
              >
                {label}
              </text>
            </g>
          );
        })}
      </svg>
      <div className="muted text-xs story-graph-note">{graph.note}</div>
    </div>
  );
}