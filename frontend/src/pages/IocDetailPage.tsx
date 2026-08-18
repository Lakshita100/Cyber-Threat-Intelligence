import { FormEvent, useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  IocCorrelation,
  IocDetail,
  Note,
  fetchAiIocExplanation,
  fetchIocCorrelation,
  fetchIocDetail,
  fetchNotes,
  createNote,
  formatRelative,
  formatTime,
} from "../api";
import { Card } from "../components/Card";
import { PageHeader } from "../components/PageHeader";
import { SeverityBadge } from "../components/Badges";
import EmptyState from "../components/EmptyState";

export default function IocDetailPage() {
  const { type = "", value = "" } = useParams<{ type: string; value: string }>();
  const [detail, setDetail] = useState<IocDetail | null>(null);
  const [ai, setAi] = useState<{ conclusion: string; confidence: string; evidence: string[] } | null>(null);
  const [correlation, setCorrelation] = useState<IocCorrelation | null>(null);
  const [correlationNote, setCorrelationNote] = useState<string | null>(null);
  const [notes, setNotes] = useState<Note[]>([]);
  const [noteText, setNoteText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const d = await fetchIocDetail(type, value);
      setDetail(d);
      try {
        setAi(await fetchAiIocExplanation(type, value));
      } catch {
        setAi(null);
      }
      try {
        const corr = await fetchIocCorrelation(type, value);
        setCorrelation(corr);
        setCorrelationNote(null);
      } catch {
        setCorrelation(null);
        setCorrelationNote("Correlation graph (Neo4j) is unreachable; only direct evidence is shown.");
      }
      try {
        setNotes(await fetchNotes("ioc", `${type}:${value}`));
      } catch {
        setNotes([]);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load IOC");
    } finally {
      setLoading(false);
    }
  }, [type, value]);

  useEffect(() => {
    void load();
  }, [load]);

  const onAddNote = useCallback(
    async (e: FormEvent) => {
      e.preventDefault();
      if (!noteText.trim()) return;
      setError(null);
      try {
        await createNote("ioc", `${type}:${value}`, noteText.trim());
        setNoteText("");
        setNotes(await fetchNotes("ioc", `${type}:${value}`));
      } catch (err) {
        setError(err instanceof Error ? err.message : "failed to add note");
      }
    },
    [noteText, type, value],
  );

  if (loading) return <div className="banner">Loading IOC…</div>;

  if (error) {
    return (
      <div className="page">
        <PageHeader title="IOC Investigation" />
        <div className="banner error">Error: {error}</div>
        <EmptyState title="Not found" detail="No findings reference this IOC." />
      </div>
    );
  }

  if (!detail) return <EmptyState title="No data available" />;

  return (
    <div className="page page-wide">
      <PageHeader
        title={`${type}:${detail.indicator.value}`}
        subtitle="IOC investigation · aggregate evidence from real findings"
        actions={
          <div className="btn-row">
            <Link className="btn-link" to={`/graph/indicator/${encodeURIComponent(detail.indicator.value)}`}>
              Open in Relationship Graph →
            </Link>
            <Link className="btn-link" to={`/reports?ioc_type=${encodeURIComponent(type)}&ioc_value=${encodeURIComponent(detail.indicator.value)}`}>
              Generate IOC Report →
            </Link>
          </div>
        }
      />

      <RiskAssessmentPanel detail={detail} />

      <div className="dash-grid three">
        <Card title="Source provenance" className="span-1">
          <ProvenancePanel detail={detail} />
        </Card>

        <Card title="AI analysis (evidence-based)" className="span-1">
          {ai ? (
            <>
              <div className="ai-conclusion">
                {ai.conclusion}
                {ai.confidence && <span className="chip">confidence: {ai.confidence}</span>}
              </div>
              {ai.evidence.length > 0 && (
                <ul className="ref-list">
                  {ai.evidence.map((line, i) => (
                    <li key={i}>{line}</li>
                  ))}
                </ul>
              )}
            </>
          ) : (
            <EmptyState title="No AI analysis" detail="Analysis unavailable for this IOC." />
          )}
        </Card>

        <Card title="Related intelligence (derived correlation)" className="span-1">
          {correlationNote && <p className="muted">{correlationNote}</p>}
          {correlation && (
            <>
              {correlation.distinct_sources > 0 && (
                <p className="muted">
                  {correlation.distinct_sources} distinct source(s) report this indicator in the graph.
                </p>
              )}
              {correlation.techniques.length > 0 && (
                <>
                  <h4 className="section-h">ATT&CK techniques</h4>
                  <div className="chip-row">
                    {correlation.techniques.map((t) => (
                      <span key={t.technique_id} className="chip mono">
                        {t.technique_id}
                        {t.name ? ` · ${t.name}` : ""}
                      </span>
                    ))}
                  </div>
                </>
              )}
              {correlation.vulnerabilities.length > 0 && (
                <>
                  <h4 className="section-h">Vulnerabilities</h4>
                  <div className="chip-row">
                    {correlation.vulnerabilities.map((c) => (
                      <span key={c} className="chip mono">
                        {c}
                      </span>
                    ))}
                  </div>
                </>
              )}
              {correlation.observing_events.length === 0 && correlation.techniques.length === 0 && correlation.vulnerabilities.length === 0 && (
                <EmptyState title="No graph correlation" detail="No derived relationships recorded for this IOC." />
              )}
            </>
          )}
          {!correlation && !correlationNote && (
            <EmptyState title="No correlation data" detail="Correlation requires the relationship graph." />
          )}
        </Card>
      </div>

      <div className="dash-grid three">
        <Card title="Evidence findings (direct evidence)" className="span-2">
          {detail.findings.length === 0 ? (
            <EmptyState title="No evidence" />
          ) : (
            <table className="findings-table">
              <thead>
                <tr>
                  <th>Event</th>
                  <th>Source</th>
                  <th>Severity</th>
                  <th>Risk</th>
                  <th>Confidence</th>
                  <th>Seen</th>
                </tr>
              </thead>
              <tbody>
                {detail.findings.map((f) => (
                  <tr key={f.id}>
                    <td className="mono">{f.event_id}</td>
                    <td>
                      {f.source_name}
                      {f.source_url && (
                        <a className="muted src-url" href={f.source_url} target="_blank" rel="noreferrer">
                          {" · "}source
                        </a>
                      )}
                    </td>
                    <td>
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td className="mono">{Math.round(f.risk_score * 100)}/100</td>
                    <td className="mono">{Math.round(f.confidence * 100)}%</td>
                    <td className="muted">{new Date(f.created_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>

        <Card title="Evidence timeline" className="span-1">
          <Timeline detail={detail} />
        </Card>
      </div>

      <Card title="Analyst notes" className="span-2">
        <form className="create-form" onSubmit={onAddNote}>
          <input
            className="search-input"
            placeholder="Add an analyst note (plain text)"
            value={noteText}
            onChange={(e) => setNoteText(e.target.value)}
          />
          <button className="btn-primary" type="submit" disabled={!noteText.trim()}>
            Add note
          </button>
        </form>
        {notes.length === 0 ? (
          <EmptyState title="No notes" detail="Add the first analyst note for this IOC." />
        ) : (
          <div className="note-list">
            {notes.map((n) => (
              <div key={n.id} className="note-item">
                <div className="note-meta muted">
                  {n.author} · {formatTime(n.created_at)}
                </div>
                <div className="note-content">{n.content}</div>
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}

function RiskAssessmentPanel({ detail }: { detail: IocDetail }) {
  const risk = detail.max_risk;
  const severity = detail.max_risk_severity;
  const confidence = detail.best_confidence;
  return (
    <div className="risk-panel">
      <div className="risk-score-block">
        <div className="stat-label">RISK SCORE</div>
        <div className={`risk-score value-${severity ?? "low"}`}>{risk != null ? `${risk}` : "—"}</div>
        <div className="risk-score-max">/ 100</div>
        <div className="risk-sev">
          {severity ? <SeverityBadge severity={severity} /> : <span className="muted">no severity</span>}
        </div>
      </div>

      <div className="risk-evidence">
        <div className="stat-label">WHY THIS SCORE</div>
        <ul className="ref-list">
          {risk != null && <li>Maximum observed risk score across findings: {risk}/100.</li>}
          {detail.distinct_sources >= 2 && (
            <li>Observed by {detail.distinct_sources} independent sources.</li>
          )}
          {detail.finding_count >= 2 && (
            <li>{detail.finding_count} recorded observations (repeated observation).</li>
          )}
          {confidence != null && <li>Best confidence across sources: {confidence}%.</li>}
          {risk == null && detail.finding_count === 0 && <li>No risk-scored findings recorded.</li>}
        </ul>
      </div>

      <div className="risk-conf">
        <div className="stat-label">CONFIDENCE</div>
        <div className="conf-bar">
          <div
            className="conf-fill"
            style={{ width: `${confidence ?? 0}%`, background: confidence != null && confidence >= 70 ? "#22c55e" : "#ca8a04" }}
          />
        </div>
        <div className="conf-label mono">{confidence != null ? `${confidence}%` : "—"}</div>
      </div>
    </div>
  );
}

function ProvenancePanel({ detail }: { detail: IocDetail }) {
  return (
    <div className="provenance">
      <div className="detail-grid">
        <div className="detail-field">
          <span className="detail-label">First seen</span>
          <span className="mono">{formatRelative(detail.first_seen)}</span>
        </div>
        <div className="detail-field">
          <span className="detail-label">Last seen</span>
          <span className="mono">{formatRelative(detail.last_seen)}</span>
        </div>
        <div className="detail-field">
          <span className="detail-label">Distinct sources</span>
          <span className="mono">{detail.distinct_sources}</span>
        </div>
        <div className="detail-field">
          <span className="detail-label">Observations</span>
          <span className="mono">{detail.finding_count}</span>
        </div>
        <div className="detail-field">
          <span className="detail-label">IOC types seen</span>
          <span className="mono">{detail.related_types.join(", ") || "—"}</span>
        </div>
      </div>
      {detail.sources.length === 0 ? (
        <EmptyState title="No sources" />
      ) : (
        <ul className="ref-list">
          {detail.sources.map((s) => (
            <li key={s} className="mono">
              {s}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function Timeline({ detail }: { detail: IocDetail }) {
  const events = detail.findings
    .flatMap((f) => [
      { time: f.created_at, label: "Observed", source: `${f.source_name} · ${f.event_id}` },
    ])
    .sort((a, b) => new Date(a.time).getTime() - new Date(b.time).getTime());
  if (events.length === 0) return <EmptyState title="No timeline" detail="No observations recorded." />;
  return (
    <div className="timeline">
      {events.map((evt, i) => (
        <div key={i} className="timeline-item">
          <div className="timeline-dot" />
          <div className="timeline-body">
            <div className="timeline-label">{evt.label}</div>
            <div className="timeline-time mono">{formatTime(evt.time)}</div>
            <div className="timeline-source muted">{evt.source}</div>
          </div>
        </div>
      ))}
    </div>
  );
}