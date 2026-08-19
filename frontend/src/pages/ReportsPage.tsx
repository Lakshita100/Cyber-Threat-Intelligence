import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Report, fetchReportCsv, fetchReports, generateReport } from "../api";
import { Card } from "../components/Card";
import { PageHeader } from "../components/PageHeader";
import EmptyState from "../components/EmptyState";

const REPORT_TYPES = [
  { key: "daily", label: "Daily Intelligence" },
  { key: "weekly", label: "Weekly Intelligence" },
  { key: "incident", label: "Incident Report" },
  { key: "ioc", label: "IOC Investigation" },
  { key: "threat_actor", label: "Threat Actor Report" },
  { key: "campaign", label: "Campaign Report" },
];

export default function ReportsPage() {
  const [reports, setReports] = useState<Report[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [generating, setGenerating] = useState(false);
  const [selected, setSelected] = useState<Report | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [params] = useSearchParams();

  const load = useCallback(async () => {
    setError(null);
    try {
      setReports(await fetchReports());
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load reports");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  // Support /reports?ioc_type=..&ioc_value=.. deep links: auto-generate an IOC report.
  useEffect(() => {
    const iocType = params.get("ioc_type");
    const iocValue = params.get("ioc_value");
    if (iocType && iocValue) {
      void onGenerate("ioc", undefined, iocType, iocValue);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [params]);

  const onGenerate = useCallback(
    async (reportType: string, hours?: number, iocType?: string, iocValue?: string) => {
      setGenerating(true);
      setError(null);
      setNotice(null);
      try {
        const report = await generateReport({ report_type: reportType, hours, ioc_type: iocType, ioc_value: iocValue });
        setNotice(`Report generated from real findings (${report.content?.total_threats ?? "?"} threats).`);
        setSelected(report);
        await load();
      } catch (e) {
        setError(e instanceof Error ? e.message : "failed to generate report");
      } finally {
        setGenerating(false);
      }
    },
    [load],
  );

  const onExport = useCallback(async (report: Report) => {
    try {
      const csv = await fetchReportCsv(report.id);
      const blob = new Blob([csv], { type: "text/csv" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${report.report_type}-${report.id}.csv`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      setError(e instanceof Error ? e.message : "export failed");
    }
  }, []);

  return (
    <div className="page page-wide">
      <PageHeader
        title="Reports Management Workspace"
        subtitle="Generated from real persisted findings — no fabricated numbers"
        actions={
          <div className="btn-row flex-wrap">
            {REPORT_TYPES.map((t) => (
              <button
                key={t.key}
                className="btn-primary"
                disabled={generating}
                onClick={() => void onGenerate(t.key, 168)}
              >
                {generating ? "…" : `+ Generate ${t.label}`}
              </button>
            ))}
          </div>
        }
      />

      {notice && <div className="banner success">{notice}</div>}
      {error && <div className="banner error">Error: {error}</div>}
      {loading && <div className="banner">Loading reports…</div>}

      {selected && (
        <Card title={`CTI Report Preview: ${selected.title}`} className="span-2 mb-4">
          <ReportView report={selected} />
          <div className="btn-row mt-4">
            <button className="btn-primary" onClick={() => void onExport(selected)}>
              Export CSV Document
            </button>
            <button className="btn-secondary" onClick={() => window.print()}>
              Print PDF Report
            </button>
            <button className="btn-secondary" onClick={() => setSelected(null)}>
              Close Preview
            </button>
          </div>
        </Card>
      )}

      {!loading && reports.length === 0 && !selected && (
        <EmptyState title="No reports yet" detail="Generate a daily, weekly, incident, or IOC investigation report." />
      )}

      {reports.length > 0 && (
        <div className="table-wrap">
          <div className="table-toolbar">{reports.length} saved intelligence report(s)</div>
          <table className="findings-table">
            <thead>
              <tr>
                <th>Report ID</th>
                <th>Type</th>
                <th>Title</th>
                <th>Period</th>
                <th>Threat Count</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {reports.map((r) => {
                const c = (r.content ?? {}) as Record<string, unknown>;
                return (
                  <tr key={r.id}>
                    <td className="mono">#REP-{r.id}</td>
                    <td className="mono">{r.report_type}</td>
                    <td className="font-bold">{r.title}</td>
                    <td className="muted">
                      {r.period_start ? new Date(r.period_start).toLocaleDateString() : "—"}
                    </td>
                    <td className="mono">{String(c.total_threats ?? "—")}</td>
                    <td>
                      <button className="btn-link" onClick={() => setSelected(r)}>
                        View Document
                      </button>
                      <button className="btn-link" onClick={() => void onExport(r)}>
                        Export CSV
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function ReportView({ report }: { report: Report }) {
  const c = (report.content ?? {}) as Record<string, unknown>;
  const severity = (c.severity_breakdown as Record<string, number>) ?? {};
  const types = (c.indicator_type_breakdown as Record<string, number>) ?? {};
  const iocs = (c.top_iocs as Array<Record<string, unknown>>) ?? [];
  const sources = (c.sources as string[]) ?? [];
  const actions = (c.recommended_actions as Array<{ priority: string; action: string }>) ?? [];

  return (
    <div className="cti-report-document card p-6">
      <div className="report-header-banner flex justify-between border-b pb-4 mb-4">
        <div>
          <h2 className="text-xl font-bold uppercase tracking-wide">Cyber Threat Intelligence Report</h2>
          <div className="mono text-xs muted">{report.title} · Document Ref #REP-{report.id}</div>
        </div>
        <div className="text-right mono text-xs muted">
          <div>Generated: {new Date().toLocaleDateString()}</div>
          <div>Classification: TLP:AMBER</div>
        </div>
      </div>

      {/* EXECUTIVE SUMMARY */}
      <section className="report-doc-section mb-6">
        <h3 className="text-md font-bold uppercase border-b pb-1 mb-2">1. Executive Summary</h3>
        <p className="text-sm">
          This intelligence report synthesizes recorded findings collected across active platform sources.
          Total threat count evaluated: <span className="mono font-bold">{String(c.total_threats ?? 0)}</span> indicators.
        </p>
      </section>

      {/* THREAT OVERVIEW & SEVERITY */}
      <section className="report-doc-section mb-6">
        <h3 className="text-md font-bold uppercase border-b pb-1 mb-2">2. Threat Overview & Severity Distribution</h3>
        <div className="stats-grid small mb-3">
          <div className="stat">
            <div className="stat-label">Total Threat Findings</div>
            <div className="stat-value">{String(c.total_threats ?? "—")}</div>
          </div>
          {Object.entries(severity).map(([k, v]) => (
            <div className="stat" key={k}>
              <div className="stat-label">{k}</div>
              <div className="stat-value">{String(v)}</div>
            </div>
          ))}
        </div>
        {Object.keys(types).length > 0 && (
          <div className="chip-row">
            {Object.entries(types).map(([k, v]) => (
              <span className="chip" key={k}>
                {k}: {String(v)}
              </span>
            ))}
          </div>
        )}
      </section>

      {/* IMPORTANT IOCS */}
      {iocs.length > 0 && (
        <section className="report-doc-section mb-6">
          <h3 className="text-md font-bold uppercase border-b pb-1 mb-2">3. Important Indicators of Compromise (IOCs)</h3>
          <table className="findings-table">
            <thead>
              <tr>
                <th>Type</th>
                <th>Indicator Value</th>
                <th>Risk Score</th>
              </tr>
            </thead>
            <tbody>
              {iocs.map((i, idx) => (
                <tr key={idx}>
                  <td className="mono">{String(i.indicator_type)}</td>
                  <td className="mono font-bold">{String(i.indicator_value)}</td>
                  <td className="mono">{String(i.max_risk)}/100</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {/* SOURCES & PROVENANCE */}
      {sources.length > 0 && (
        <section className="report-doc-section mb-6">
          <h3 className="text-md font-bold uppercase border-b pb-1 mb-2">4. Data Sources & Provenance</h3>
          <div className="chip-row">
            {sources.map((s) => (
              <span className="chip mono" key={s}>
                {s}
              </span>
            ))}
          </div>
        </section>
      )}

      {/* THREAT ACTORS & CAMPAIGNS */}
      <section className="report-doc-section mb-6">
        <h3 className="text-md font-bold uppercase border-b pb-1 mb-2">5. Threat Actors & Campaigns</h3>
        <p className="muted text-xs">
          No evidence-backed Threat Actor or Campaign profiles attached to these indicators. Unverified attribution models are excluded.
        </p>
      </section>

      {/* RISK ASSESSMENT & RECOMMENDED ACTIONS */}
      <section className="report-doc-section mb-6">
        <h3 className="text-md font-bold uppercase border-b pb-1 mb-2">6. Risk Assessment & Recommended Actions</h3>
        {(c.risk_assessment as string | undefined) && (
          <p className="text-sm mb-3">{String(c.risk_assessment)}</p>
        )}
        {actions.length > 0 && (
          <ul className="ref-list">
            {actions.map((a, i) => (
              <li key={i}>
                <span className={`chip priority-${a.priority}`}>{a.priority}</span> {a.action}
              </li>
            ))}
          </ul>
        )}
      </section>

      {/* APPENDIX / EVIDENCE */}
      <section className="report-doc-section">
        <h3 className="text-md font-bold uppercase border-b pb-1 mb-2">7. Appendix & Evidence Log</h3>
        <p className="muted text-xs">
          All findings and raw record IDs are indexed in the OSINT CTI Platform PostgreSQL database.
        </p>
      </section>
    </div>
  );
}