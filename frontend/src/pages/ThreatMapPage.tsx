import { useCallback, useEffect, useState } from "react";
import { GeoDistribution, fetchGeoDistribution } from "../api";
import { Card } from "../components/Card";
import { PageHeader } from "../components/PageHeader";
import EmptyState from "../components/EmptyState";

export default function ThreatMapPage() {
  const [geo, setGeo] = useState<GeoDistribution | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setError(null);
    try {
      setGeo(await fetchGeoDistribution());
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to load geolocation");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="page">
      <PageHeader title="Threat Map" subtitle="Geographic distribution of threat IPs (honest, unresolved)" />

      {error && <div className="banner error">Error: {error}</div>}
      {loading && <div className="banner">Loading geolocation…</div>}

      {!loading && geo && (
        <>
          <div className="stats-grid small">
            <div className="stat">
              <div className="stat-label">Threat IPs</div>
              <div className="stat-value">{geo.total_ips}</div>
            </div>
            <div className="stat">
              <div className="stat-label">Resolved</div>
              <div className="stat-value">{geo.resolved}</div>
            </div>
            <div className="stat">
              <div className="stat-label">Unresolved</div>
              <div className="stat-value">{geo.unresolved}</div>
            </div>
            <div className="stat">
              <div className="stat-label">Provider</div>
              <div className="stat-value mono" style={{ fontSize: 13 }}>
                {geo.provider ?? "none"}
              </div>
            </div>
          </div>

          <Card title="Map coverage" className="span-2">
            {geo.note && <p className="muted">{geo.note}</p>}
            <div className="map-placeholder">
              {geo.countries.length === 0 ? (
                <EmptyState
                  icon="◎"
                  title="No geolocation data"
                  detail="A geolocation provider is not configured. Country assignments are never fabricated."
                />
              ) : (
                <ul className="ref-list">
                  {geo.countries.map((c) => (
                    <li key={c.country} className="mono">
                      {c.country}: {c.count}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </Card>
        </>
      )}
    </div>
  );
}