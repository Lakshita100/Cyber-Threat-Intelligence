import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import ThreatMapComponent from "./ThreatMap";
import { GeoMarker } from "../api";

const MARKER: GeoMarker = {
  id: "ip:203.0.113.5",
  ioc: "203.0.113.5",
  type: "ipv4",
  severity: "critical",
  risk_score: 95,
  source: "darknet_paste",
  event_id: "evt-1",
  country: "United States",
  country_code: "US",
  city: "New York",
  region: "New York",
  latitude: 40.7128,
  longitude: -74.006,
  detected_at: "2026-08-14T00:00:00+00:00",
};

function renderControlled({ markers = [], error = null }: { markers?: GeoMarker[]; error?: string | null } = {}) {
  return render(
    <MemoryRouter>
      <ThreatMapComponent variant="compact" markers={markers} error={error} />
    </MemoryRouter>,
  );
}

describe("ThreatMapComponent", () => {
  it("shows the empty state when there are no geographically resolved threats", () => {
    renderControlled({ markers: [] });
    expect(screen.getByText("No geographically resolved threats available")).toBeInTheDocument();
  });

  it("shows a load error instead of the map overlay when the API fails", () => {
    renderControlled({ markers: [], error: "unavailable" });
    expect(screen.getByText("Unable to load live threat locations")).toBeInTheDocument();
  });

  it("renders the severity legend and Full Map link in compact mode", () => {
    renderControlled({ markers: [] });
    expect(screen.getByText("Critical")).toBeInTheDocument();
    expect(screen.getByText("High")).toBeInTheDocument();
    expect(screen.getByText("Medium")).toBeInTheDocument();
    expect(screen.getByText("Low")).toBeInTheDocument();
    expect(screen.getByText("Full Map →")).toBeInTheDocument();
  });

  it("does not show the empty state when real markers are provided", () => {
    renderControlled({ markers: [MARKER] });
    expect(screen.queryByText("No geographically resolved threats available")).not.toBeInTheDocument();
  });
});
