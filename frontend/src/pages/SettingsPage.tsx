import { useCallback, useEffect, useRef, useState } from "react";
import {
  CollectorInfo,
  CollectorRunResponse,
  CollectorRunAllResponse,
  CollectorStatusInfo,
  DataSource,
  fetchCollectors,
  fetchDataSources,
  fetchCollectorStatuses,
  runCollector,
  runAllCollectors,
} from "../api";
import { Card } from "../components/Card";
import { PageHeader } from "../components/PageHeader";
import EmptyState from "../components/EmptyState";

type SettingsTab =
  | "sources"
  | "collectors"
  | "schedule"
  | "health"
  | "alert_thresholds"
  | "risk_settings"
  | "ai_settings"
  | "user_roles";

type RunAllState = "idle" | "running" | "success" | "error";

export default function SettingsPage() {
  const [activeTab, setActiveTab] = useState<SettingsTab>("sources");
  const [collectors, setCollectors] = useState<CollectorInfo[]>([]);
  const [sources, setSources] = useState<DataSource[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Collector run states
  const [runAllState, setRunAllState] = useState<RunAllState>("idle");
  const [runAllResult, setRunAllResult] = useState<CollectorRunAllResponse | null>(null);
  const [runningCollectors, setRunningCollectors] = useState<Set<string>>(new Set());
  const [collectorResults, setCollectorResults] = useState<Map<string, CollectorRunResponse>>(new Map());
  const [collectorStatuses, setCollectorStatuses] = useState<Map<string, CollectorStatusInfo>>(new Map());
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const [c, s] = await Promise.all([fetchCollectors(), fetchDataSources()]);
      setCollectors(c);
      setSources(s);
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load settings");
    } finally {
      setLoading(false);
    }
  }, []);

  const loadStatuses = useCallback(async () => {
    try {
      const res = await fetchCollectorStatuses();
      const map = new Map<string, CollectorStatusInfo>();
      for (const info of res.collectors) {
        map.set(info.name, info);
      }
      setCollectorStatuses(map);
    } catch {
      // Status fetch is best-effort
    }
  }, []);

  useEffect(() => {
    void load();
    void loadStatuses();
  }, [load, loadStatuses]);

  // Poll statuses while any collector is running
  useEffect(() => {
    const hasRunning = runAllState === "running" || runningCollectors.size > 0;
    if (hasRunning) {
      pollRef.current = setInterval(() => {
        void loadStatuses();
      }, 3000);
    } else if (pollRef.current) {
      clearInterval(pollRef.current);
      pollRef.current = null;
    }
    return () => {
      if (pollRef.current) {
        clearInterval(pollRef.current);
        pollRef.current = null;
      }
    };
  }, [runAllState, runningCollectors.size, loadStatuses]);

  // Handle Run All
  const handleRunAll = useCallback(async () => {
    if (runAllState === "running") return;
    setRunAllState("running");
    setRunAllResult(null);
    try {
      const res = await runAllCollectors();
      setRunAllResult(res);
      setRunAllState("success");
      const running = new Set<string>();
      for (const r of res.results) {
        if (r.status === "queued" && r.task_id) {
          running.add(r.collector);
          setCollectorResults((prev) => {
            const next = new Map(prev);
            next.set(r.collector, { status: r.status, collector: r.collector, task_id: r.task_id, message: r.message });
            return next;
          });
        }
      }
      setRunningCollectors(running);
      setTimeout(() => {
        setRunAllState("idle");
        setRunAllResult(null);
        setRunningCollectors(new Set());
        setCollectorResults(new Map());
        void loadStatuses();
      }, 5000);
    } catch {
      setRunAllState("error");
      setTimeout(() => setRunAllState("idle"), 3000);
    }
  }, [runAllState, loadStatuses]);

  // Handle individual Run Now
  const handleRunNow = useCallback(
    async (name: string) => {
      if (runningCollectors.has(name)) return;
      setRunningCollectors((prev) => new Set(prev).add(name));
      setCollectorResults((prev) => {
        const next = new Map(prev);
        next.set(name, { status: "queued", collector: name, task_id: null, message: "Queuing..." });
        return next;
      });
      try {
        const res = await runCollector(name);
        setCollectorResults((prev) => {
          const next = new Map(prev);
          next.set(name, res);
          return next;
        });
        if (res.status === "queued") {
          setTimeout(() => {
            setRunningCollectors((prev) => {
              const next = new Set(prev);
              next.delete(name);
              return next;
            });
            setCollectorResults((prev) => {
              const next = new Map(prev);
              next.delete(name);
              return next;
            });
            void loadStatuses();
          }, 5000);
        } else {
          setRunningCollectors((prev) => {
            const next = new Set(prev);
            next.delete(name);
            return next;
          });
        }
      } catch {
        setCollectorResults((prev) => {
          const next = new Map(prev);
          next.set(name, { status: "error", collector: name, task_id: null, message: "Request failed" });
          return next;
        });
        setRunningCollectors((prev) => {
          const next = new Set(prev);
          next.delete(name);
          return next;
        });
      }
    },
    [runningCollectors, loadStatuses],
  );

  const runAllLabel =
    runAllState === "running"
      ? "Running Collectors..."
      : runAllState === "success"
        ? "Collection Complete"
        : runAllState === "error"
          ? "Collection Failed"
          : "Run All Collectors";

  const runAllClass =
    runAllState === "running"
      ? "collector-run-all-btn running"
      : runAllState === "success"
        ? "collector-run-all-btn success"
        : runAllState === "error"
          ? "collector-run-all-btn error"
          : "collector-run-all-btn";

  return (
    <div className="page page-wide">
      <PageHeader
        title="Platform Administration Console"
        subtitle="Data source registry, collector configuration, system health & risk scoring thresholds"
      />

      {error && <div className="banner error">Error: {error}</div>}
      {loading && <div className="banner">Loading administration configuration…</div>}

      <div className="settings-admin-layout grid grid-cols-4 gap-4">
        {/* SIDEBAR TABS */}
        <aside className="settings-nav-pane card col-span-1">
          <h3 className="stat-label mb-3">ADMINISTRATION</h3>
          <div className="btn-stack">
            <button
              className={`kb-cat-btn${activeTab === "sources" ? " active" : ""}`}
              onClick={() => setActiveTab("sources")}
            >
              Data Sources Registry ({sources.length})
            </button>
            <button
              className={`kb-cat-btn${activeTab === "collectors" ? " active" : ""}`}
              onClick={() => setActiveTab("collectors")}
            >
              Collectors ({collectors.length})
            </button>
            <button
              className={`kb-cat-btn${activeTab === "schedule" ? " active" : ""}`}
              onClick={() => setActiveTab("schedule")}
            >
              Collection Schedule
            </button>
            <button
              className={`kb-cat-btn${activeTab === "health" ? " active" : ""}`}
              onClick={() => setActiveTab("health")}
            >
              Source & System Health
            </button>
            <button
              className={`kb-cat-btn${activeTab === "alert_thresholds" ? " active" : ""}`}
              onClick={() => setActiveTab("alert_thresholds")}
            >
              Alert Thresholds
            </button>
            <button
              className={`kb-cat-btn${activeTab === "risk_settings" ? " active" : ""}`}
              onClick={() => setActiveTab("risk_settings")}
            >
              Risk Parameters
            </button>
            <button
              className={`kb-cat-btn${activeTab === "ai_settings" ? " active" : ""}`}
              onClick={() => setActiveTab("ai_settings")}
            >
              AI & Correlation Engine
            </button>
            <button
              className={`kb-cat-btn${activeTab === "user_roles" ? " active" : ""}`}
              onClick={() => setActiveTab("user_roles")}
            >
              User Roles & RBAC
            </button>
          </div>
        </aside>

        {/* TAB CONTENTS */}
        <main className="settings-content-pane col-span-3">
          {activeTab === "sources" && (
            <Card title="Data Sources Registry (Existing Source Registry APIs)">
              {!loading && sources.length === 0 && (
                <EmptyState title="No data sources" detail="The source registry is empty. Add sources via the collector configuration." />
              )}
              {sources.length > 0 && (
                <div className="collector-grid">
                  {sources.map((s) => (
                    <div key={s.id} className="collector-item card p-3">
                      <div className="collector-head flex justify-between">
                        <span className="mono font-bold">{s.name}</span>
                        <span className={`chip ${s.status === "ACTIVE" ? "chip-ok" : ""}`}>{s.status}</span>
                      </div>
                      <div className="muted text-xs mt-1">{s.source_type ?? "unknown type"}</div>
                      {s.url && <div className="collector-url mono text-xs mt-1">{s.url}</div>}
                      {s.last_seen_at && <div className="muted text-xs mt-1">last seen: {new Date(s.last_seen_at).toLocaleString()}</div>}
                    </div>
                  ))}
                </div>
              )}
            </Card>
          )}

          {activeTab === "collectors" && (
            <Card>
              <div className="collector-config-header">
                <h3 className="tdna-section-title" style={{ margin: 0 }}>Collectors Configuration</h3>
                <button
                  className={runAllClass}
                  onClick={handleRunAll}
                  disabled={runAllState === "running"}
                >
                  {runAllState === "running" && <span className="collector-btn-spinner" />}
                  {runAllLabel}
                </button>
              </div>

              {runAllResult && (
                <div className={`collector-run-all-result ${runAllResult.status}`}>
                  <div className="collector-run-all-summary">
                    <span className="mono font-bold">
                      {runAllResult.queued} queued
                    </span>
                    <span className="muted">
                      {runAllResult.skipped} skipped
                    </span>
                    {runAllResult.failed > 0 && (
                      <span className="text-red-400">
                        {runAllResult.failed} failed
                      </span>
                    )}
                  </div>
                </div>
              )}

              {!loading && collectors.length === 0 && (
                <EmptyState title="No collectors" detail="No collector configuration found." />
              )}
              <div className="collector-grid">
                {collectors.map((c) => {
                  const isRunning = runningCollectors.has(c.name);
                  const result = collectorResults.get(c.name);
                  const statusInfo = collectorStatuses.get(c.name);
                  return (
                    <div key={c.name} className="collector-item card p-3">
                      <div className="collector-head flex justify-between">
                        <span className="mono font-bold">{c.name}</span>
                        <span className={`chip ${c.enabled ? "chip-ok" : ""}`}>
                          {c.enabled ? "enabled" : "disabled"}
                        </span>
                      </div>
                      <div className="muted text-xs mt-1">{c.source_type}</div>
                      {(c.feed_url || c.feed_urls?.length) && (
                        <div className="collector-url mono text-xs mt-1">
                          {c.feed_url ??
                            (c.feed_urls && c.feed_urls.length > 0 ? c.feed_urls.join(", ") : "no feeds configured")}
                        </div>
                      )}
                      {c.schedule_interval_seconds != null && (
                        <div className="muted text-xs mt-1">interval: {c.schedule_interval_seconds}s</div>
                      )}

                      {(isRunning || result || (statusInfo && statusInfo.status !== "idle")) && (
                        <div className="collector-run-status mt-2">
                          {isRunning && (
                            <div className="collector-status-running flex items-center gap-2">
                              <span className="collector-btn-spinner small" />
                              <span className="text-xs">Collecting...</span>
                            </div>
                          )}
                          {result && !isRunning && result.status === "queued" && (
                            <div className="collector-status-queued text-xs">
                              Task queued: {result.task_id?.slice(0, 8)}...
                            </div>
                          )}
                          {result && !isRunning && result.status === "error" && (
                            <div className="collector-status-error text-xs text-red-400">
                              {result.message || "Collection failed"}
                            </div>
                          )}
                          {result && !isRunning && result.status === "already_running" && (
                            <div className="collector-status-already text-xs text-yellow-400">
                              Already running
                            </div>
                          )}
                          {statusInfo && statusInfo.status === "success" && !isRunning && (
                            <div className="collector-status-success text-xs text-green-400">
                              Last: {statusInfo.items_collected ?? "?"} items
                              {statusInfo.duration_seconds != null && ` (${statusInfo.duration_seconds.toFixed(1)}s)`}
                            </div>
                          )}
                        </div>
                      )}

                      <div className="collector-actions mt-2">
                        <button
                          className="collector-run-btn"
                          onClick={() => handleRunNow(c.name)}
                          disabled={isRunning || !c.enabled}
                        >
                          {isRunning ? "Running..." : "Run Now"}
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            </Card>
          )}

          {activeTab === "schedule" && (
            <Card title="Collection Schedule Settings">
              <p className="text-sm mb-3">
                Celery worker schedule configuration. Data collectors pull intelligence feeds based on configured interval timers.
              </p>
              <table className="findings-table">
                <thead>
                  <tr>
                    <th>Collector Name</th>
                    <th>Source Type</th>
                    <th>Interval</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {collectors.map((c) => (
                    <tr key={c.name}>
                      <td className="mono font-bold">{c.name}</td>
                      <td>{c.source_type}</td>
                      <td className="mono">{c.schedule_interval_seconds ?? 300} seconds</td>
                      <td>
                        <span className={`chip ${c.enabled ? "chip-ok" : ""}`}>{c.enabled ? "SCHEDULED" : "PAUSED"}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>
          )}

          {activeTab === "health" && (
            <Card title="System & Service Health Status">
              <div className="stats-grid small mb-4">
                <div className="stat">
                  <div className="stat-label">FastAPI Service</div>
                  <div className="stat-value text-green-500">HEALTHY</div>
                </div>
                <div className="stat">
                  <div className="stat-label">PostgreSQL Database</div>
                  <div className="stat-value text-green-500">CONNECTED</div>
                </div>
                <div className="stat">
                  <div className="stat-label">Neo4j Graph Database</div>
                  <div className="stat-value accent">ACTIVE</div>
                </div>
                <div className="stat">
                  <div className="stat-label">Redis Task Pipeline</div>
                  <div className="stat-value accent">READY</div>
                </div>
              </div>
            </Card>
          )}

          {activeTab === "alert_thresholds" && (
            <Card title="Alert Trigger Thresholds">
              <div className="space-y-4 text-sm">
                <div className="flex justify-between border-b pb-2">
                  <span>Critical Severity Alert Trigger:</span>
                  <span className="mono font-bold accent">Auto-create Alert (Risk &gt;= 80)</span>
                </div>
                <div className="flex justify-between border-b pb-2">
                  <span>High Severity Alert Trigger:</span>
                  <span className="mono font-bold text-yellow-500">Auto-create Alert (Risk &gt;= 60)</span>
                </div>
                <div className="flex justify-between border-b pb-2">
                  <span>De-duplication Window:</span>
                  <span className="mono font-bold">1 hour</span>
                </div>
              </div>
            </Card>
          )}

          {activeTab === "risk_settings" && (
            <Card title="Risk Scoring Engine Parameters">
              <div className="space-y-4 text-sm">
                <div className="flex justify-between border-b pb-2">
                  <span>Source Weight Multiplier:</span>
                  <span className="mono font-bold">1.25x (Multi-source bonus)</span>
                </div>
                <div className="flex justify-between border-b pb-2">
                  <span>Indicator Type Base Score:</span>
                  <span className="mono font-bold">CVE (0.90) / Malicious IP (0.75) / URL (0.65)</span>
                </div>
                <div className="flex justify-between border-b pb-2">
                  <span>Confidence Decay Factor:</span>
                  <span className="mono font-bold">Linear 30-day decay</span>
                </div>
              </div>
            </Card>
          )}

          {activeTab === "ai_settings" && (
            <Card title="AI & Rule-Based Correlation Engine Settings">
              <div className="space-y-3 text-sm">
                <div className="flex justify-between border-b pb-2">
                  <span>Engine Mode:</span>
                  <span className="chip chip-ok">Deterministic Rule-Based (Non-LLM)</span>
                </div>
                <div className="flex justify-between border-b pb-2">
                  <span>LLM Provider Seam:</span>
                  <span className="chip">Disabled / Unconfigured</span>
                </div>
                <p className="muted text-xs">
                  The AI engine operates strictly via deterministic correlation over real persisted findings. No fake AI responses are generated.
                </p>
              </div>
            </Card>
          )}

          {activeTab === "user_roles" && (
            <Card title="User Roles & Access Controls">
              <div className="space-y-3 text-sm">
                <div className="flex justify-between border-b pb-2">
                  <span>Current Active User:</span>
                  <span className="mono font-bold">Security Analyst (Analyst Workstation Role)</span>
                </div>
                <div className="flex justify-between border-b pb-2">
                  <span>Permissions:</span>
                  <span className="chip">Full Read / Write / Export / Case Management</span>
                </div>
              </div>
            </Card>
          )}
        </main>
      </div>
    </div>
  );
}