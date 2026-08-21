import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  ThreatStoryDetail,
  ThreatStoryTimeline,
  StoryGraph,
  fetchThreatStory,
  fetchThreatStoryGraph,
  fetchThreatStoryTimeline,
  formatRelative,
  formatTime,
  severityColor,
} from "../api";
import { Card } from "../components/Card";
import EmptyState from "../components/EmptyState";
import { PageHeader } from "../components/PageHeader";
import RiskMeter, { getRiskColor } from "../components/RiskMeter";
import StoryGraphView from "../components/StoryGraph";
import Timeline, { TimelineEvent } from "../components/Timeline";

export default function ThreatStoryDetailPage() {
  const { id } = useParams<{ id: string }>();
  const storyId = Number(id);

  const [story, setStory] = useState<ThreatStoryDetail | null>(null);
  const [timeline, setTimeline] = useState<ThreatStoryTimeline | null>(null);
  const [graph, setGraph] = useState<StoryGraph | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (Number.isNaN(storyId)) {
      setError("Invalid story id");
      setLoading(false);
      return;
    }
    setError(null);
    try {
      const [detail, tl, gr] = await Promise.all([
        fetchThreatStory(storyId),
        fetchThreatStoryTimeline(storyId),
        fetchThreatStoryGraph(storyId),
      ]);
      setStory(detail);
      setTimeline(tl);
      setGraph(gr);
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load threat story");
    } finally {
      setLoading(false);
    }
  }, [storyId]);

  useEffect(() => {
    void load();
  }, [load]);

  if (loading && !story) {
    return (
      <div className="page page-wide">
        <PageHeader title="Threat Story" subtitle="Loading evidence-backed investigation…" />
        <div className="banner">Loading threat story…</div>
      </div>
    );
  }

  if (error && !story) {
    return (
      <div className="page page-wide">
        <PageHeader title="Threat Story" subtitle="Evidence-backed investigation workspace" />
        <div className="banner error">Error: {error}</div>
        <Link to="/threat-feed" className="btn-link">
          ← Back to Threat Feed
        </Link>
      </div>
    );
  }

  if (!story) {
    return (
      <div className="page page-wide">
        <PageHeader title="Threat Story" subtitle="Evidence-backed investigation workspace" />
        <EmptyState title="Threat story not found" detail="No story exists with this id." />
      </div>
    );
  }

  const timelineEvents: TimelineEvent[] = (timeline?.events || []).map((evt) => ({
    id: evt.id,
    title: evt.detail || evt.event_type,
    type: "observation",
    timestamp: evt.created_at,
    source: evt.source_name,
    badge: evt.event_type,
  }));

  return (
    <div className="page page-wide">
      <PageHeader
        title={story.title}
        subtitle={`Threat Story #${story.id}`}
        actions={<Link to="/threat-feed" className="btn-link">← Threat Feed</Link>}
      />

      {error && <div className="banner error">Error: {error}</div>}

      {/* ── Story header strip ── */}
      <div className="story-header">
        <div className="story-header-block">
          <span className="stat-label">Status</span>
          <span className={`status-badge story-status-${(story.status || "ACTIVE").toLowerCase()}`}>
            {story.status}
          </span>
        </div>
        <div className="story-header-block">
          <span className="stat-label">Overall Risk</span>
          <RiskMeter score={story.overall_risk} size="md" />
        </div>
        <div className="story-header-block">
          <span className="stat-label">Confidence</span>
          <div className="confidence-meter">
            <div className="risk-meter-bar-bg">
              <div
                className="risk-meter-bar-fill"
                style={{
                  width: `${Math.min(100, Math.max(0, story.overall_confidence ?? 0))}%`,
                  backgroundColor: "#34d399",
                }}
              />
            </div>
            <div className="mono font-bold" style={{ color: "#34d399" }}>
              {story.overall_confidence != null ? story.overall_confidence : 0}/100
            </div>
          </div>
        </div>
        <div className="story-header-block">
          <span className="stat-label">Scope</span>
          <div className="story-scope">
            <span>{story.finding_count} findings</span>
            <span>{story.entity_count} entities</span>
            <span>{story.source_count} sources</span>
          </div>
        </div>
        <div className="story-header-block">
          <span className="stat-label">Window</span>
          <div className="story-scope">
            <span>First: {formatTime(story.first_seen)}</span>
            <span>Last: {formatRelative(story.last_seen)}</span>
          </div>
        </div>
      </div>

      <div className="dash-grid three">
        {/* ── Summary ── */}
        <Card title="What happened" className="span-2">
          <p className="text-sm" style={{ color: "#c8d2e4", lineHeight: 1.5 }}>
            {story.summary.text}
          </p>

          <h4 className="stat-label mb-1" style={{ marginTop: 14 }}>
            Confirmed evidence
          </h4>
          {story.summary.confirmed.length === 0 ? (
            <div className="muted text-xs">No direct confirmations recorded yet.</div>
          ) : (
            <ul className="story-statements story-confirmed">
              {story.summary.confirmed.map((c, i) => (
                <li key={i}>
                  <span className="story-statement-badge">CONFIRMED</span>
                  <span>{c.statement}</span>
                  {c.source && <span className="muted"> — {c.source}</span>}
                </li>
              ))}
            </ul>
          )}

          <h4 className="stat-label mb-1" style={{ marginTop: 14 }}>
            Potential / inferred relationships
          </h4>
          {story.summary.potential.length === 0 ? (
            <div className="muted text-xs">No inferred relationships recorded.</div>
          ) : (
            <ul className="story-statements story-potential">
              {story.summary.potential.map((c, i) => (
                <li key={i}>
                  <span className="story-statement-badge">POTENTIAL</span>
                  <span>{c.statement}</span>
                  {c.source && <span className="muted"> — {c.source}</span>}
                </li>
              ))}
            </ul>
          )}
        </Card>

        {/* ── Risk & confidence explanation ── */}
        <Card title="Why this story is risky & how confident we are">
          <h4 className="stat-label mb-1">Risk breakdown</h4>
          <table className="mini-table" style={{ width: "100%" }}>
            <tbody>
              <tr><td className="muted">Base risk (max finding)</td><td className="mono">{story.risk_explanation.base_risk}</td></tr>
              <tr><td className="muted">Multi-source bonus</td><td className="mono">+{story.risk_explanation.multi_source_bonus}</td></tr>
              <tr><td className="muted">Correlation bonus</td><td className="mono">+{story.risk_explanation.correlation_bonus}</td></tr>
              <tr><td className="muted">Recency bonus</td><td className="mono">+{story.risk_explanation.recency_bonus}</td></tr>
              <tr>
                <td className="muted">Final risk</td>
                <td className="mono font-bold" style={{ color: getRiskColor(story.risk_explanation.final_risk) }}>
                  {story.risk_explanation.final_risk}/100
                </td>
              </tr>
            </tbody>
          </table>

          <h4 className="stat-label mb-1" style={{ marginTop: 12 }}>Confidence breakdown</h4>
          <table className="mini-table" style={{ width: "100%" }}>
            <tbody>
              <tr><td className="muted">Independent sources</td><td className="mono">{story.confidence_explanation.independent_sources}</td></tr>
              <tr><td className="muted">Confirmed relationships</td><td className="mono">{story.confidence_explanation.confirmed_relationships}</td></tr>
              <tr><td className="muted">Provenance completeness</td><td className="mono">{story.confidence_explanation.provenance_completeness}%</td></tr>
              <tr><td className="muted">Avg relationship strength</td><td className="mono">{story.confidence_explanation.average_relationship_strength}</td></tr>
            </tbody>
          </table>
          <h4 className="stat-label mb-1" style={{ marginTop: 12 }}>Why we say this</h4>
          <ul className="story-reasons">
            {(story.confidence_explanation.reasons || []).map((r, i) => (
              <li key={i} className="muted text-xs">• {r}</li>
            ))}
          </ul>
        </Card>
      </div>

      <div className="dash-grid three">
        {/* ── Entities ── */}
        <Card title={`Entities (${story.entities.length})`} className="span-2">
          {story.entities.length === 0 ? (
            <EmptyState title="No entities" detail="No indicators are attached to this story yet." />
          ) : (
            <table className="mini-table" style={{ width: "100%" }}>
              <thead>
                <tr>
                  <th>Indicator</th>
                  <th>Type</th>
                  <th>Risk</th>
                  <th>Sources</th>
                  <th>Findings</th>
                  <th>First Seen</th>
                  <th>Last Seen</th>
                </tr>
              </thead>
              <tbody>
                {story.entities.map((e) => (
                  <tr key={`${e.indicator_type}:${e.indicator_value}`}>
                    <td className="mono">
                      <Link
                        to={`/ioc/${encodeURIComponent(e.indicator_type)}/${encodeURIComponent(e.indicator_value)}`}
                        className="btn-link"
                      >
                        {e.indicator_value}
                      </Link>
                    </td>
                    <td className="muted">{e.indicator_type}</td>
                    <td>
                      {e.risk != null ? (
                        <span className="mono font-bold" style={{ color: getRiskColor(e.risk) }}>{e.risk}</span>
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </td>
                    <td className="muted">{e.sources.join(", ")}</td>
                    <td>{e.finding_count}</td>
                    <td className="muted">{formatTime(e.first_seen)}</td>
                    <td className="muted">{formatRelative(e.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>

        {/* ── Graph ── */}
        <Card title="Evidence Graph">
          {graph ? <StoryGraphView graph={graph} /> : <div className="muted text-xs">Graph loading…</div>}
        </Card>
      </div>

      <div className="dash-grid three">
        {/* ── Evidence chain ── */}
        <Card title={`Evidence Chain (${story.evidence.length})`} className="span-2">
          {story.evidence.length === 0 ? (
            <EmptyState title="No evidence rows" detail="This story has no recorded relationship evidence." />
          ) : (
            <table className="mini-table" style={{ width: "100%" }}>
              <thead>
                <tr>
                  <th>Relationship</th>
                  <th>Status</th>
                  <th>Strength</th>
                  <th>Source</th>
                  <th>Evidence</th>
                </tr>
              </thead>
              <tbody>
                {story.evidence.map((ev, i) => (
                  <tr key={i}>
                    <td className="mono">
                      {ev.indicator_type}:{ev.indicator_value}
                      <div className="muted text-xs">{ev.relationship_type}</div>
                    </td>
                    <td>
                      <span className={`story-statement-badge story-badge-${ev.relationship_status.toLowerCase()}`}>
                        {ev.relationship_status}
                      </span>
                    </td>
                    <td className="mono">{ev.relationship_strength.toFixed(2)}</td>
                    <td className="muted">{ev.source_name}</td>
                    <td className="text-xs" style={{ color: "#c8d2e4" }}>{ev.evidence}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>

        {/* ── Timeline ── */}
        <Card title="Timeline">
          <Timeline
            events={timelineEvents}
            emptyMessage="No timeline events recorded for this story."
          />
        </Card>
      </div>

      {story.findings.length > 0 && (
        <Card title={`Provenance — Source Findings (${story.findings.length})`}>
          <table className="mini-table" style={{ width: "100%" }}>
            <thead>
              <tr>
                <th>Severity</th>
                <th>Indicator</th>
                <th>Source</th>
                <th>Risk</th>
                <th>Confidence</th>
                <th>Observed</th>
              </tr>
            </thead>
            <tbody>
              {story.findings.map((f) => (
                <tr key={f.finding_id}>
                  <td>
                    <span
                      className="status-badge"
                      style={{ borderColor: severityColor(f.severity), color: severityColor(f.severity) }}
                    >
                      {f.severity}
                    </span>
                  </td>
                  <td className="mono">
                    {f.indicator_type}:{f.indicator_value}
                  </td>
                  <td className="muted">
                    {f.source_name}
                    {f.source_url && (
                      <a href={f.source_url} target="_blank" rel="noreferrer" className="btn-link" style={{ marginLeft: 6 }}>
                        source
                      </a>
                    )}
                  </td>
                  <td className="mono">{f.risk_score ?? "—"}</td>
                  <td className="muted">{f.confidence ?? "—"}%</td>
                  <td className="muted">{formatRelative(f.observed_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
    </div>
  );
}