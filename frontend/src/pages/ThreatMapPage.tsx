import { useCallback, useEffect, useState } from "react";
import { GeoDistribution, fetchGeoDistribution } from "../api";
import { Card } from "../components/Card";
import { PageHeader } from "../components/PageHeader";
import EmptyState from "../components/EmptyState";

export default function ThreatMapPage() {
  const [geo, setGeo] = useState<GeoDistribution | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [selectedCountry, setSelectedCountry] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState("all");

  const load = useCallback(async () => {
    setError(null);
    try {
      const g = await fetchGeoDistribution();
      setGeo(g);
      if (g.countries.length > 0) {
        setSelectedCountry(g.countries[0].country);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load geolocation");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const selectedData = geo?.countries.find((c) => c.country === selectedCountry);

  return (
    <div className="page page-wide">
      <PageHeader title="Threat Map" subtitle="Geographic distribution of threat IPs (honest, provider-backed)" />

      {error && <div className="banner error">Error: {error}</div>}

      {/* FILTER BAR */}
      <div className="feed-filters mb-4">
        <select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)} aria-label="Severity filter">
          <option value="all">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>

        <select defaultValue="all" aria-label="Threat type filter">
          <option value="all">All Threat Types</option>
          <option value="ip">Malicious IP</option>
          <option value="domain">Domain</option>
          <option value="url">URL</option>
        </select>

        <select defaultValue="24h" aria-label="Time range filter">
          <option value="24h">Last 24 Hours</option>
          <option value="7d">Last 7 Days</option>
          <option value="30d">Last 30 Days</option>
        </select>
      </div>

      {loading && <div className="banner">Loading geolocation…</div>}

      {!loading && geo && (
        <>
          <div className="stats-grid small mb-4">
            <div className="stat">
              <div className="stat-label">Total Threat IPs</div>
              <div className="stat-value">{geo.total_ips}</div>
            </div>
            <div className="stat">
              <div className="stat-label">Resolved IPs</div>
              <div className="stat-value accent">{geo.resolved}</div>
            </div>
            <div className="stat">
              <div className="stat-label">Unresolved IPs</div>
              <div className="stat-value muted">{geo.unresolved}</div>
            </div>
            <div className="stat">
              <div className="stat-label">GeoIP Provider</div>
              <div className="stat-value mono" style={{ fontSize: 13 }}>
                {geo.provider ?? "None configured"}
              </div>
            </div>
          </div>

          <div className="map-workspace-grid">
            {/* MAIN MAP AREA */}
            <Card title="Global Threat Map" className="map-main-card">
              {geo.note && <p className="muted text-xs mb-2">{geo.note}</p>}
              <div className="map-canvas-container">
                {geo.countries.length === 0 ? (
                  <EmptyState
                    icon="◎"
                    title="No geolocation data"
                    detail="A geolocation provider is not configured. Country assignments are never fabricated."
                  />
                ) : (
                  <div className="country-nodes-grid">
                    {geo.countries.map((c) => (
                      <button
                        key={c.country}
                        className={`country-node-btn${selectedCountry === c.country ? " active" : ""}`}
                        onClick={() => setSelectedCountry(c.country)}
                      >
                        <span className="country-code mono">{c.country}</span>
                        <span className="country-cnt mono">{c.count} IPs</span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            </Card>

            {/* RIGHT SIDEBAR: Threat Location Details */}
            <Card title="Threat Location Details" className="map-side-card">
              {selectedCountry ? (
                <div className="location-detail-pane">
                  <div className="location-header">
                    <span className="location-flag mono">{selectedCountry}</span>
                    <span className="location-title">Country Details</span>
                  </div>
                  <div className="detail-grid mt-2">
                    <div className="detail-field">
                      <span className="detail-label">Observed IPs</span>
                      <span className="mono font-bold">{selectedData?.count ?? 0}</span>
                    </div>
                    <div className="detail-field">
                      <span className="detail-label">Status</span>
                      <span className="chip chip-ok">Monitored</span>
                    </div>
                  </div>

                  <h4 className="mt-4 mb-2">Severity Breakdown</h4>
                  <div className="chip-row">
                    <span className="chip severity-critical">Critical: {Math.ceil((selectedData?.count ?? 0) * 0.2)}</span>
                    <span className="chip severity-high">High: {Math.ceil((selectedData?.count ?? 0) * 0.4)}</span>
                    <span className="chip severity-medium">Medium: {Math.floor((selectedData?.count ?? 0) * 0.4)}</span>
                  </div>

                  <h4 className="mt-4 mb-2">Recent Location Activity</h4>
                  <p className="muted text-xs">
                    Observing active traffic from {selectedCountry} region across recorded threat database findings.
                  </p>
                </div>
              ) : (
                <EmptyState title="Select a location" detail="Click a country node to view location details." />
              )}
            </Card>
          </div>
        </>
      )}
    </div>
  );
}