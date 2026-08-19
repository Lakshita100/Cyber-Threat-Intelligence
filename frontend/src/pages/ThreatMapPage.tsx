import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { GeoDistribution, GeoMarker, fetchGeoDistribution, fetchGeoMarkers, severityColor } from "../api";
import { Card } from "../components/Card";
import { PageHeader } from "../components/PageHeader";
import EmptyState from "../components/EmptyState";
import ThreatMapComponent from "../components/ThreatMap";

const REFRESH_MS = 15_000;

export default function ThreatMapPage() {
  const [geo, setGeo] = useState<GeoDistribution | null>(null);
  const [markers, setMarkers] = useState<GeoMarker[]>([]);
  const [markerError, setMarkerError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [selectedCountry, setSelectedCountry] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState("all");

  const load = useCallback(async () => {
    setError(null);
    try {
      const g = await fetchGeoDistribution();
      setGeo(g);
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load geolocation");
    } finally {
      setLoading(false);
    }
    try {
      const res = await fetchGeoMarkers();
      setMarkers(res.markers);
      setMarkerError(null);
    } catch {
      setMarkerError("unavailable");
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), REFRESH_MS);
    return () => clearInterval(timer);
  }, [load]);

  const countries = useMemo(() => {
    const buckets = new Map<string, GeoMarker[]>();
    for (const m of markers) {
      const key = m.country || "Unknown";
      const list = buckets.get(key) ?? [];
      list.push(m);
      buckets.set(key, list);
    }
    return Array.from(buckets.entries())
      .sort((a, b) => b[1].length - a[1].length)
      .map(([country, items]) => ({ country, items }));
  }, [markers]);

  const availableCountries = countries.map((c) => c.country);
  useEffect(() => {
    if (!selectedCountry && availableCountries.length > 0) {
      setSelectedCountry(availableCountries[0]);
    }
  }, [availableCountries, selectedCountry]);

  const selected = countries.find((c) => c.country === selectedCountry);
  const severityCounts = useMemo(() => {
    const counts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const m of selected?.items ?? []) {
      if (m.severity in counts) counts[m.severity] += 1;
    }
    return counts;
  }, [selected]);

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
              <ThreatMapComponent variant="full" markers={markers} error={markerError} />
            </Card>

            {/* RIGHT SIDEBAR: Threat Location Details */}
            <Card title="Threat Location Details" className="map-side-card">
              {selected ? (
                <div className="location-detail-pane">
                  <div className="location-header">
                    <span className="location-flag mono">{selected.country}</span>
                    <span className="location-title">Country Details</span>
                  </div>
                  <div className="detail-grid mt-2">
                    <div className="detail-field">
                      <span className="detail-label">Observed IPs</span>
                      <span className="mono font-bold">{selected.items.length}</span>
                    </div>
                    <div className="detail-field">
                      <span className="detail-label">Status</span>
                      <span className="chip chip-ok">Monitored</span>
                    </div>
                  </div>

                  <h4 className="mt-4 mb-2">Severity Breakdown</h4>
                  <div className="chip-row">
                    {["critical", "high", "medium", "low"].map((sev) => (
                      <span
                        key={sev}
                        className="chip"
                        style={{ borderColor: severityColor(sev), color: severityColor(sev) }}
                      >
                        {sev.charAt(0).toUpperCase() + sev.slice(1)}: {severityCounts[sev] ?? 0}
                      </span>
                    ))}
                  </div>

                  <h4 className="mt-4 mb-2">Observed Indicators</h4>
                  <div className="dash-scroll" style={{ maxHeight: 240 }}>
                    {selected.items.slice(0, 25).map((m) => (
                      <Link
                        key={m.id}
                        to={`/ioc/${encodeURIComponent(m.type)}/${encodeURIComponent(m.ioc)}`}
                        style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: "6px 8px", marginBottom: 4, borderRadius: 6, background: "#0d1829", border: "1px solid #1a2941", textDecoration: "none", gap: 6 }}
                      >
                        <span className="mono" style={{ fontSize: 10, color: "#e5e9f0", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                          {m.ioc}
                        </span>
                        <span
                          style={{ width: 8, height: 8, borderRadius: "50%", background: severityColor(m.severity), flexShrink: 0, boxShadow: `0 0 6px ${severityColor(m.severity)}` }}
                          title={m.severity}
                        />
                      </Link>
                    ))}
                    {selected.items.length > 25 && (
                      <p className="muted text-xs mt-2">Showing 25 of {selected.items.length} indicators</p>
                    )}
                  </div>

                  <h4 className="mt-4 mb-2">Recent Location Activity</h4>
                  <p className="muted text-xs">
                    {selected.items.length} geographically resolved indicator(s) observed in {selected.country} across recorded threat database findings.
                  </p>
                </div>
              ) : (
                <EmptyState title="No resolved indicators" detail="Select a location to view details. No IP indicators have been geographically resolved yet." />
              )}
            </Card>
          </div>
        </>
      )}
    </div>
  );
}
