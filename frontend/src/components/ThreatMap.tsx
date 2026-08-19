import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { DivIcon, divIcon } from "leaflet";
import { MapContainer, Marker, Popup, TileLayer } from "react-leaflet";
import MarkerClusterGroup from "react-leaflet-cluster";
import { GeoMarker, fetchGeoMarkers, formatTime, severityColor } from "../api";

const REFRESH_MS = 15_000;
const DARK_TILE_URL = "https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png";
const TILE_ATTRIBUTION =
  '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> &copy; <a href="https://carto.com/attributions">CARTO</a>';

// Bounded world view so the full globe fits inside the compact card without
// a hardcoded center country.
const WORLD_BOUNDS: [[number, number], [number, number]] = [[-58, -140], [74, 165]];

interface ThreatMapProps {
  /** "compact" renders the dashboard card map + legend; "full" renders the page map. */
  variant?: "compact" | "full";
  /** Controlled mode: parent supplies markers (and refresh) via its own polling. */
  markers?: GeoMarker[];
  /** Controlled mode: parent-supplied error state. */
  error?: string | null;
}

function severityLabel(severity: string): string {
  if (!severity) return "Threat";
  return severity.charAt(0).toUpperCase() + severity.slice(1);
}

function markerIcon(severity: string): DivIcon {
  const color = severityColor(severity);
  return divIcon({
    className: "threat-marker-icon",
    html: `<span class="threat-marker ${severity}" style="--marker-color:${color}"></span>`,
    iconSize: [18, 18],
    iconAnchor: [9, 9],
    popupAnchor: [0, -9],
  });
}

function clusterIcon(cluster: { getChildCount: () => number }): DivIcon {
  const count = cluster.getChildCount();
  return divIcon({
    className: "threat-cluster-icon",
    html: `<div class="threat-cluster">${count > 99 ? "99+" : count}</div>`,
    iconSize: [34, 34],
    iconAnchor: [17, 17],
  });
}

export default function ThreatMapComponent({
  variant = "compact",
  markers: controlledMarkers,
  error: controlledError,
}: ThreatMapProps) {
  const isControlled = controlledMarkers !== undefined;
  const [markers, setMarkers] = useState<GeoMarker[]>(controlledMarkers ?? []);
  const [error, setError] = useState<string | null>(controlledError ?? null);
  const [tilesFailed, setTilesFailed] = useState(false);

  useEffect(() => {
    if (isControlled) {
      setMarkers(controlledMarkers);
      setError(controlledError ?? null);
      return;
    }
    let cancelled = false;
    async function load() {
      try {
        const res = await fetchGeoMarkers();
        if (cancelled) return;
        setMarkers(res.markers);
        setError(null);
      } catch (e) {
        if (cancelled) return;
        setError(e instanceof Error ? e.message : "failed to load threat markers");
      }
    }
    void load();
    const timer = setInterval(() => void load(), REFRESH_MS);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [isControlled, controlledMarkers, controlledError]);

  const compact = variant === "compact";

  return (
    <div className={`threat-map ${compact ? "threat-map-compact" : "threat-map-full"}`}>
      <div className="threat-map-canvas">
        {error && (
          <div className="threat-map-error">
            Unable to load live threat locations
          </div>
        )}

        <MapContainer
          bounds={WORLD_BOUNDS}
          boundsOptions={{ padding: [8, 8] }}
          zoomSnap={0.5}
          minZoom={1}
          maxZoom={compact ? 10 : 16}
          scrollWheelZoom
          className="threat-map-leaflet"
        >
          <TileLayer
            url={DARK_TILE_URL}
            attribution={TILE_ATTRIBUTION}
            eventHandlers={{
              tileerror: () => setTilesFailed(true),
            }}
          />
          <MarkerClusterGroup
            iconCreateFunction={clusterIcon}
            showCoverageOnHover={false}
            maxClusterRadius={compact ? 42 : 55}
          >
            {markers.map((m) => (
              <Marker key={m.id} position={[m.latitude, m.longitude]} icon={markerIcon(m.severity)}>
                <Popup className="threat-popup">
                  <div className="threat-popup-body">
                    <div className="threat-popup-title" style={{ color: severityColor(m.severity) }}>
                      {severityLabel(m.severity)} Threat
                    </div>
                    <div className="threat-popup-row">
                      <span>IOC</span>
                      <b className="mono">{m.ioc}</b>
                    </div>
                    <div className="threat-popup-row">
                      <span>Type</span>
                      <b>{m.type}</b>
                    </div>
                    {m.risk_score != null && (
                      <div className="threat-popup-row">
                        <span>Risk Score</span>
                        <b>{m.risk_score}</b>
                      </div>
                    )}
                    {m.source && (
                      <div className="threat-popup-row">
                        <span>Source</span>
                        <b>{m.source}</b>
                      </div>
                    )}
                    {m.country && (
                      <div className="threat-popup-row">
                        <span>Country</span>
                        <b>{m.country}</b>
                      </div>
                    )}
                    {m.city && (
                      <div className="threat-popup-row">
                        <span>City</span>
                        <b>{m.city}</b>
                      </div>
                    )}
                    {m.detected_at && (
                      <div className="threat-popup-row">
                        <span>Detected</span>
                        <b>{formatTime(m.detected_at)}</b>
                      </div>
                    )}
                    <Link
                      className="threat-popup-link"
                      to={`/ioc/${encodeURIComponent(m.type)}/${encodeURIComponent(m.ioc)}`}
                    >
                      View IOC →
                    </Link>
                  </div>
                </Popup>
              </Marker>
            ))}
          </MarkerClusterGroup>
        </MapContainer>

        {!error && markers.length === 0 && (
          <div className="threat-map-empty">
            No geographically resolved threats available
          </div>
        )}

        {!error && tilesFailed && (
          <div className="threat-map-tiles-warn">
            Map tiles unavailable — markers are unaffected
          </div>
        )}
      </div>

      {compact && (
        <div className="threat-map-footer">
          <div className="threat-map-legend">
            {[["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"]].map(([sev, label]) => (
              <span key={sev} className="threat-legend-item">
                <span className="threat-legend-dot" style={{ background: severityColor(sev) }} />
                {label}
              </span>
            ))}
          </div>
          <Link to="/threat-map" className="btn-link" style={{ fontSize: 10 }}>
            Full Map →
          </Link>
        </div>
      )}
    </div>
  );
}
