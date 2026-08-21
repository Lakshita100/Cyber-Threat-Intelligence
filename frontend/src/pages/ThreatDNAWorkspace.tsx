import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  InvestigationDetail,
  InvestigationGraphNode,
  fetchInvestigationV2,
  formatRelative,
  formatTime,
} from "../api";
import { Card } from "../components/Card";
import EmptyState from "../components/EmptyState";
import { SeverityBadge } from "../components/Badges";
import Timeline, { TimelineEvent } from "../components/Timeline";

function getRiskLevel(score: number): string {
  if (score >= 80) return "CRITICAL";
  if (score >= 60) return "HIGH";
  if (score >= 30) return "MEDIUM";
  return "LOW";
}

function getRiskColor(score: number): string {
  if (score >= 80) return "#dc2626";
  if (score >= 60) return "#ea580c";
  if (score >= 30) return "#ca8a04";
  return "#2563eb";
}

function getConfidenceLevel(score: number): string {
  if (score >= 80) return "High Confidence";
  if (score >= 50) return "Medium Confidence";
  return "Low Confidence";
}

function getConfidenceColor(score: number): string {
  if (score >= 80) return "#34d399";
  if (score >= 50) return "#fbbf24";
  return "#f87171";
}

function getDuration(firstSeen: string | null, lastSeen: string | null): string {
  if (!firstSeen || !lastSeen) return "Single observation";
  const a = new Date(firstSeen).getTime();
  const b = new Date(lastSeen).getTime();
  if (isNaN(a) || isNaN(b)) return "Unknown";
  const ms = Math.abs(b - a);
  const days = Math.floor(ms / 86400000);
  const hours = Math.floor((ms % 86400000) / 3600000);
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h`;
  const mins = Math.floor((ms % 3600000) / 60000);
  return `${mins}m`;
}

function getNodeTypeColor(type: string): string {
  switch (type) {
    case "cve": return "#dc2626";
    case "ipv4":
    case "ipv6": return "#3b82f6";
    case "domain": return "#8b5cf6";
    case "url": return "#06b6d4";
    case "sha256":
    case "sha1":
    case "md5": return "#f59e0b";
    case "source": return "#10b981";
    case "event": return "#6b7280";
    case "attack_pattern": return "#ef4444";
    default: return "#6b7280";
  }
}

function getNodeTypeLabel(type: string): string {
  switch (type) {
    case "cve": return "CVE";
    case "ipv4": return "IP";
    case "ipv6": return "IP";
    case "domain": return "Domain";
    case "url": return "URL";
    case "sha256":
    case "sha1":
    case "md5": return "Hash";
    case "source": return "Source";
    case "event": return "Event";
    case "attack_pattern": return "ATT&CK";
    default: return type;
  }
}

export default function ThreatDNAWorkspace() {
  const { id } = useParams<{ id: string }>();
  const [investigation, setInvestigation] = useState<InvestigationDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedNode, setSelectedNode] = useState<InvestigationGraphNode | null>(null);
  const [filterType, setFilterType] = useState<string>("");
  const [searchQuery, setSearchQuery] = useState("");
  const [viewMode, setViewMode] = useState<"table" | "graph">("table");
  const [jsonCopied, setJsonCopied] = useState(false);
  const [page, setPage] = useState(0);
  const PAGE_SIZE = 15;

  useEffect(() => {
    if (!id) return;
    setLoading(true);
    setError(null);
    fetchInvestigationV2(id)
      .then(setInvestigation)
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load investigation"))
      .finally(() => setLoading(false));
  }, [id]);

  const handleNodeClick = useCallback((node: InvestigationGraphNode) => {
    setSelectedNode((prev) => (prev?.id === node.id ? null : node));
  }, []);

  const filteredFindings = useMemo(() => {
    if (!investigation) return [];
    let findings = investigation.findings;
    if (filterType) {
      findings = findings.filter((f) => f.indicator_type === filterType);
    }
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      findings = findings.filter(
        (f) =>
          f.indicator_value.toLowerCase().includes(q) ||
          f.source_name.toLowerCase().includes(q) ||
          f.event_id.toLowerCase().includes(q),
      );
    }
    if (selectedNode) {
      findings = findings.filter(
        (f) =>
          f.indicator_value === selectedNode.label ||
          f.event_id.includes(selectedNode.label) ||
          f.source_name === selectedNode.label,
      );
    }
    return findings;
  }, [investigation, filterType, searchQuery, selectedNode]);

  const pagedFindings = useMemo(
    () => filteredFindings.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE),
    [filteredFindings, page],
  );
  const totalPages = Math.max(1, Math.ceil(filteredFindings.length / PAGE_SIZE));

  const indicatorTypes = useMemo(() => {
    if (!investigation) return [];
    const types: Record<string, number> = {};
    for (const f of investigation.findings) {
      types[f.indicator_type] = (types[f.indicator_type] || 0) + 1;
    }
    return Object.entries(types).sort((a, b) => b[1] - a[1]);
  }, [investigation]);

  const handleCopyJson = useCallback(() => {
    if (!investigation) return;
    const payload = selectedNode
      ? { node: selectedNode, related_findings: filteredFindings.slice(0, 20) }
      : { investigation };
    navigator.clipboard.writeText(JSON.stringify(payload, null, 2)).then(() => {
      setJsonCopied(true);
      setTimeout(() => setJsonCopied(false), 2000);
    });
  }, [investigation, selectedNode, filteredFindings]);

  if (loading) {
    return (
      <div className="page page-wide">
        <div className="tdna-loading">
          <div className="tdna-loading-spinner" />
          <span>Loading investigation...</span>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="page page-wide">
        <EmptyState title="Unable to load investigation" detail={error} />
      </div>
    );
  }

  if (!investigation) {
    return (
      <div className="page page-wide">
        <EmptyState title="Investigation not found" detail="No correlated evidence found for this investigation ID." />
      </div>
    );
  }

  const riskColor = getRiskColor(investigation.overall_risk);
  const confColor = getConfidenceColor(investigation.overall_confidence);
  const riskLevel = getRiskLevel(investigation.overall_risk);
  const confLevel = getConfidenceLevel(investigation.overall_confidence);

  return (
    <div className="page page-wide tdna-workspace">
      {/* Investigation Header */}
      <div className="tdna-header">
        <div className="tdna-breadcrumb">
          <Link to="/threat-feed" className="tdna-breadcrumb-link">Threat Feed</Link>
          <span className="tdna-breadcrumb-sep">/</span>
          <span className="tdna-breadcrumb-current">Threat DNA</span>
        </div>
        <h1 className="tdna-title">{investigation.title}</h1>
        <div className="tdna-header-meta">
          <span className="tdna-inv-id mono">Investigation: {investigation.id}</span>
          <span className={`tdna-status-badge tdna-status-${investigation.status.toLowerCase()}`}>
            {investigation.status}
          </span>
          <div className="tdna-header-actions">
            <button className="tdna-action-btn" disabled title="Change status (coming soon)">
              Change Status
            </button>
            <button className="tdna-action-btn" disabled title="Export report (coming soon)">
              Export Report
            </button>
          </div>
        </div>
      </div>

      {/* Top Metric Cards */}
      <div className="tdna-metrics">
        {/* Risk Gauge */}
        <Card className="tdna-metric-card">
          <div className="tdna-metric-header">Overall Risk Gauge</div>
          <div className="tdna-gauge-container">
            <svg viewBox="0 0 120 120" className="tdna-gauge">
              <circle cx="60" cy="60" r="50" fill="none" stroke="#1e293b" strokeWidth="10" />
              <circle
                cx="60" cy="60" r="50" fill="none"
                stroke={riskColor} strokeWidth="10"
                strokeDasharray={`${(investigation.overall_risk / 100) * 314} 314`}
                strokeDashoffset="78.5" strokeLinecap="round"
                transform="rotate(-90 60 60)"
              />
              <text x="60" y="55" textAnchor="middle" fill={riskColor} fontSize="28" fontWeight="700" fontFamily="monospace">
                {investigation.overall_risk}
              </text>
              <text x="60" y="72" textAnchor="middle" fill="#94a3b8" fontSize="10">
                risk score
              </text>
            </svg>
          </div>
          <div className="tdna-metric-level" style={{ color: riskColor }}>{riskLevel}</div>
        </Card>

        {/* Confidence Gauge */}
        <Card className="tdna-metric-card">
          <div className="tdna-metric-header">Confidence Score Widget</div>
          <div className="tdna-gauge-container">
            <svg viewBox="0 0 120 120" className="tdna-gauge">
              <circle cx="60" cy="60" r="50" fill="none" stroke="#1e293b" strokeWidth="10" />
              <circle
                cx="60" cy="60" r="50" fill="none"
                stroke={confColor} strokeWidth="10"
                strokeDasharray={`${(investigation.overall_confidence / 100) * 314} 314`}
                strokeDashoffset="78.5" strokeLinecap="round"
                transform="rotate(-90 60 60)"
              />
              <text x="60" y="55" textAnchor="middle" fill={confColor} fontSize="28" fontWeight="700" fontFamily="monospace">
                {investigation.overall_confidence}%
              </text>
              <text x="60" y="72" textAnchor="middle" fill="#94a3b8" fontSize="10">
                confidence
              </text>
            </svg>
          </div>
          <div className="tdna-metric-level" style={{ color: confColor }}>{confLevel}</div>
        </Card>

        {/* Lifespan Tracker */}
        <Card className="tdna-metric-card">
          <div className="tdna-metric-header">Lifespan Tracker</div>
          <div className="tdna-lifespan">
            <div className="tdna-lifespan-row">
              <span className="tdna-lifespan-label">First seen</span>
              <span className="tdna-lifespan-value mono">{formatRelative(investigation.first_seen)}</span>
            </div>
            <div className="tdna-lifespan-row">
              <span className="tdna-lifespan-label">Last seen</span>
              <span className="tdna-lifespan-value mono">{formatRelative(investigation.last_seen)}</span>
            </div>
            <div className="tdna-lifespan-divider" />
            <div className="tdna-lifespan-row">
              <span className="tdna-lifespan-label">Active duration</span>
              <span className="tdna-lifespan-value mono" style={{ color: "#4f8cff" }}>
                {getDuration(investigation.first_seen, investigation.last_seen)}
              </span>
            </div>
            <div className="tdna-lifespan-stats">
              <div className="tdna-lifespan-stat">
                <span className="tdna-lifespan-stat-val mono">{investigation.event_count}</span>
                <span className="tdna-lifespan-stat-label">events</span>
              </div>
              <div className="tdna-lifespan-stat">
                <span className="tdna-lifespan-stat-val mono">{investigation.indicator_count}</span>
                <span className="tdna-lifespan-stat-label">indicators</span>
              </div>
              <div className="tdna-lifespan-stat">
                <span className="tdna-lifespan-stat-val mono">{investigation.source_count}</span>
                <span className="tdna-lifespan-stat-label">sources</span>
              </div>
              {investigation.cve_count > 0 && (
                <div className="tdna-lifespan-stat">
                  <span className="tdna-lifespan-stat-val mono" style={{ color: "#f87171" }}>{investigation.cve_count}</span>
                  <span className="tdna-lifespan-stat-label">CVEs</span>
                </div>
              )}
            </div>
          </div>
        </Card>
      </div>

      {/* Main Content: Graph + JSON */}
      <div className="tdna-main-content">
        {/* Left: Graph + Evidence */}
        <div className="tdna-left-panel">
          {/* Correlation Summary */}
          {investigation.correlation.reasons.length > 0 && (
            <Card className="tdna-correlation-card">
              <h3 className="tdna-section-title">Threat DNA / Correlation Summary</h3>
              <p className="tdna-correlation-text">
                This investigation contains {investigation.findings.length} linked findings across{" "}
                {indicatorTypes.length} indicator type{indicatorTypes.length !== 1 ? "s" : ""} and{" "}
                {investigation.source_count} ingestion source{investigation.source_count !== 1 ? "s" : ""}.
              </p>
              <ul className="tdna-correlation-reasons">
                {investigation.correlation.reasons.map((r, i) => (
                  <li key={i}>{r}</li>
                ))}
              </ul>
            </Card>
          )}

          {/* Graph Visualization */}
          <Card className="tdna-graph-card">
            <div className="tdna-graph-header">
              <h3 className="tdna-section-title">Threat DNA Graph</h3>
              <span className="muted" style={{ fontSize: 12 }}>
                {investigation.graph.nodes.length} nodes, {investigation.graph.edges.length} edges
              </span>
            </div>
            <div className="tdna-graph-area">
              <svg width="100%" height="400" viewBox="0 0 800 400">
                {investigation.graph.edges.slice(0, 200).map((edge, i) => {
                  const fromNode = investigation.graph.nodes.find((n) => n.id === edge.from);
                  const toNode = investigation.graph.nodes.find((n) => n.id === edge.to);
                  if (!fromNode || !toNode) return null;
                  const fi = investigation.graph.nodes.indexOf(fromNode);
                  const ti = investigation.graph.nodes.indexOf(toNode);
                  const x1 = 100 + (fi % 10) * 65;
                  const y1 = 40 + Math.floor(fi / 10) * 45;
                  const x2 = 100 + (ti % 10) * 65;
                  const y2 = 40 + Math.floor(ti / 10) * 45;
                  return (
                    <line key={i} x1={x1} y1={y1} x2={x2} y2={y2}
                      stroke={edge.confidence === "CONFIRMED" ? "#334155" : "#1e293b"}
                      strokeWidth={edge.confidence === "CONFIRMED" ? 1.5 : 0.8} />
                  );
                })}
                {investigation.graph.nodes.slice(0, 80).map((node) => {
                  const idx = investigation.graph.nodes.indexOf(node);
                  const x = 100 + (idx % 10) * 65;
                  const y = 40 + Math.floor(idx / 10) * 45;
                  const isSelected = selectedNode?.id === node.id;
                  const color = getNodeTypeColor(node.type);
                  const r = node.kind === "indicator" ? 12 : node.kind === "vulnerability" ? 14 : 10;
                  return (
                    <g key={node.id} onClick={() => handleNodeClick(node)} style={{ cursor: "pointer" }}>
                      <circle cx={x} cy={y} r={r + (isSelected ? 3 : 0)}
                        fill={isSelected ? color : `${color}88`}
                        stroke={isSelected ? "#fff" : color} strokeWidth={isSelected ? 2 : 1} />
                      <text x={x} y={y + r + 12} textAnchor="middle"
                        fill={isSelected ? "#fff" : "#94a3b8"} fontSize="8" fontFamily="monospace">
                        {node.label.length > 12 ? node.label.slice(0, 12) + "\u2026" : node.label}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>
            <div className="tdna-graph-legend">
              {["indicator", "cve", "source", "event", "attack_pattern"].map((t) => (
                <span key={t} className="tdna-legend-item">
                  <span className="tdna-legend-dot" style={{ background: getNodeTypeColor(t) }} />
                  {getNodeTypeLabel(t)}
                </span>
              ))}
            </div>
          </Card>

          {/* Timeline */}
          <Card className="tdna-timeline-card">
            <h3 className="tdna-section-title">Evidence Timeline</h3>
            <Timeline
              events={investigation.findings.slice(0, 30).map((f, i): TimelineEvent => ({
                id: `${f.event_id}-${i}`,
                title: f.indicator_value,
                type: "observation",
                timestamp: f.observed_at,
                details: `${f.indicator_type} from ${f.source_name}`,
                source: f.source_name,
                badge: f.indicator_type.toUpperCase(),
              }))}
              emptyMessage="No timeline events recorded for this investigation."
            />
          </Card>

          {/* NVD / CVE Section */}
          {investigation.cves.length > 0 && (
            <Card className="tdna-cves-card">
              <h3 className="tdna-section-title">NVD Vulnerabilities ({investigation.cves.length})</h3>
              <div className="tdna-cves-list">
                {investigation.cves.map((cve) => (
                  <div key={cve.cve_id} className="tdna-cve-row">
                    <span className="tdna-cve-id mono" style={{ color: "#f87171" }}>{cve.cve_id}</span>
                    <span className="tdna-cve-cvss mono" style={{ color: getRiskColor((cve.cvss ?? 0) * 10) }}>
                      CVSS {cve.cvss?.toFixed(1) ?? "\u2014"}
                    </span>
                    <SeverityBadge severity={cve.severity ?? "low"} />
                    {cve.description && (
                      <span className="tdna-cve-desc muted">{cve.description.slice(0, 120)}{cve.description.length > 120 ? "\u2026" : ""}</span>
                    )}
                  </div>
                ))}
              </div>
            </Card>
          )}

          {/* ATT&CK Techniques */}
          {investigation.techniques.length > 0 && (
            <Card className="tdna-techniques-card">
              <h3 className="tdna-section-title">ATT&CK Techniques ({investigation.techniques.length})</h3>
              <div className="tdna-techniques-list">
                {investigation.techniques.map((t) => (
                  <div key={t.technique_id} className="tdna-technique-row">
                    <span className="tdna-tech-id mono" style={{ color: "#818cf8" }}>{t.technique_id}</span>
                    <span>{t.name}</span>
                    <span className="muted" style={{ fontSize: 12 }}>({t.indicators.length})</span>
                  </div>
                ))}
              </div>
            </Card>
          )}

          {/* Evidence Matrix */}
          <Card className="tdna-evidence-card">
            <div className="tdna-evidence-header">
              <div>
                <h3 className="tdna-section-title">Linked Findings & Evidence Matrix</h3>
                <p className="muted" style={{ fontSize: 12, margin: "4px 0 0" }}>
                  Each node is a linked indicator. Click a node to inspect its raw payload.
                </p>
              </div>
              <div className="tdna-evidence-controls">
                <input
                  className="tdna-search-input"
                  placeholder="Search indicator or source..."
                  value={searchQuery}
                  onChange={(e) => { setSearchQuery(e.target.value); setPage(0); }}
                />
                <div className="tdna-view-toggle">
                  <button className={`tdna-view-btn ${viewMode === "table" ? "active" : ""}`} onClick={() => setViewMode("table")}>Table</button>
                  <button className={`tdna-view-btn ${viewMode === "graph" ? "active" : ""}`} onClick={() => setViewMode("graph")}>Graph</button>
                </div>
              </div>
            </div>

            {/* Filter Chips */}
            <div className="tdna-filter-chips">
              <button className={`tdna-chip ${filterType === "" ? "active" : ""}`} onClick={() => { setFilterType(""); setPage(0); }}>All</button>
              {indicatorTypes.map(([type, count]) => (
                <button key={type} className={`tdna-chip ${filterType === type ? "active" : ""}`}
                  onClick={() => { setFilterType(type); setPage(0); }}>
                  {getNodeTypeLabel(type)} ({count})
                </button>
              ))}
            </div>

            {/* Evidence Table */}
            <div className="tdna-evidence-table-wrap">
              <table className="tdna-evidence-table">
                <thead>
                  <tr>
                    <th style={{ width: 40 }}>#</th>
                    <th>IOC / Indicator</th>
                    <th>Type</th>
                    <th>Ingestion Source</th>
                    <th>Date Ingested</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {pagedFindings.map((f, i) => (
                    <tr key={`${f.event_id}-${f.indicator_value}`}
                      className={selectedNode && f.indicator_value === selectedNode.label ? "tdna-row-selected" : ""}>
                      <td className="muted">{page * PAGE_SIZE + i + 1}</td>
                      <td className="mono" style={{ maxWidth: 300, overflow: "hidden", textOverflow: "ellipsis" }}>
                        {f.indicator_value}
                      </td>
                      <td>
                        <span className="tdna-type-badge" style={{ borderColor: getNodeTypeColor(f.indicator_type), color: getNodeTypeColor(f.indicator_type) }}>
                          {getNodeTypeLabel(f.indicator_type)}
                        </span>
                      </td>
                      <td>{f.source_name}</td>
                      <td className="muted">{formatTime(f.observed_at)}</td>
                      <td>
                        <button className="tdna-json-btn" onClick={() => {
                          const node = investigation.graph.nodes.find((n) => n.label === f.indicator_value);
                          if (node) handleNodeClick(node);
                        }}>View Raw JSON</button>
                      </td>
                    </tr>
                  ))}
                  {pagedFindings.length === 0 && (
                    <tr><td colSpan={6} style={{ textAlign: "center", padding: 24 }} className="muted">No findings match the current filters.</td></tr>
                  )}
                </tbody>
              </table>
            </div>

            {/* Pagination */}
            <div className="tdna-pagination">
              <span className="muted">
                Showing {filteredFindings.length > 0 ? page * PAGE_SIZE + 1 : 0}-
                {Math.min((page + 1) * PAGE_SIZE, filteredFindings.length)} of {filteredFindings.length} results
              </span>
              <div className="tdna-pagination-btns">
                <button disabled={page === 0} onClick={() => setPage(0)}>First</button>
                <button disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</button>
                <button disabled={page >= totalPages - 1} onClick={() => setPage(page + 1)}>Next</button>
                <button disabled={page >= totalPages - 1} onClick={() => setPage(totalPages - 1)}>Last</button>
              </div>
            </div>
          </Card>
        </div>

        {/* Right: JSON Panel */}
        <div className="tdna-right-panel">
          <Card className="tdna-json-card">
            <div className="tdna-json-header">
              <h3 className="tdna-section-title">Raw Payload</h3>
              <button className="tdna-copy-btn" onClick={handleCopyJson}>
                {jsonCopied ? "Copied!" : "Copy JSON"}
              </button>
            </div>
            <pre className="tdna-json-content">
              {JSON.stringify(
                selectedNode
                  ? { node: selectedNode, related: filteredFindings.slice(0, 20) }
                  : {
                      id: investigation.id,
                      title: investigation.title,
                      status: investigation.status,
                      overall_risk: investigation.overall_risk,
                      overall_confidence: investigation.overall_confidence,
                      first_seen: investigation.first_seen,
                      last_seen: investigation.last_seen,
                      event_count: investigation.event_count,
                      indicator_count: investigation.indicator_count,
                      source_count: investigation.source_count,
                      cve_count: investigation.cve_count,
                      correlation: investigation.correlation,
                      sources: investigation.sources,
                      cves: investigation.cves.map((c) => ({ cve_id: c.cve_id, cvss: c.cvss, severity: c.severity })),
                      techniques: investigation.techniques.map((t) => ({ id: t.technique_id, name: t.name })),
                    },
                null,
                2,
              )}
            </pre>
          </Card>
        </div>
      </div>
    </div>
  );
}
