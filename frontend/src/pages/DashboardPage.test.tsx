import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import DashboardPage from "./DashboardPage";
import * as api from "../api";

vi.mock("../api", async (importOriginal) => {
  const actual = await importOriginal<typeof api>();
  return {
    ...actual,
    fetchDashboardSummary: vi.fn(),
    fetchDashboardTrends: vi.fn(),
    fetchDashboardDistribution: vi.fn(),
    fetchDashboardRecent: vi.fn(),
    fetchDashboardTopIocs: vi.fn(),
    fetchThreats: vi.fn(),
    fetchGeoDistribution: vi.fn(),
    fetchGeoMarkers: vi.fn(),
    fetchAiInsights: vi.fn(),
    fetchKnowledge: vi.fn(),
    fetchActiveThreatStories: vi.fn(),
  };
});

const SUMMARY = {
  total_findings: 3,
  critical_threats: 1,
  active_iocs: 2,
  malicious_ips: 1,
  suspicious_urls: 0,
  threat_reports: 0,
  ai_risk_score: 42,
  ai_risk_score_max: null,
  ai_risk_score_avg: null,
  last_updated: "2026-08-14T00:00:00+00:00",
};

function renderPage() {
  return render(
    <MemoryRouter>
      <DashboardPage />
    </MemoryRouter>,
  );
}

describe("DashboardPage", () => {
  beforeEach(() => {
    vi.mocked(api.fetchDashboardSummary).mockReset();
    vi.mocked(api.fetchDashboardTrends).mockReset();
    vi.mocked(api.fetchDashboardDistribution).mockReset();
    vi.mocked(api.fetchDashboardRecent).mockReset();
    vi.mocked(api.fetchDashboardTopIocs).mockReset();
    vi.mocked(api.fetchThreats).mockReset();
    vi.mocked(api.fetchGeoDistribution).mockReset();
    vi.mocked(api.fetchGeoMarkers).mockReset();
    vi.mocked(api.fetchAiInsights).mockReset();
    vi.mocked(api.fetchKnowledge).mockReset();
    vi.mocked(api.fetchActiveThreatStories).mockReset();

    vi.mocked(api.fetchDashboardSummary).mockResolvedValue(SUMMARY);
    vi.mocked(api.fetchDashboardTrends).mockResolvedValue([]);
    vi.mocked(api.fetchDashboardDistribution).mockResolvedValue({ total: 0, by_type: [], by_severity: [] });
    vi.mocked(api.fetchDashboardRecent).mockResolvedValue([]);
    vi.mocked(api.fetchDashboardTopIocs).mockResolvedValue({ items: [], total: 0, limit: 10, window: "24h" });
    vi.mocked(api.fetchThreats).mockResolvedValue({ count: 0, items: [] });
    vi.mocked(api.fetchGeoDistribution).mockResolvedValue({
      provider: null,
      note: "no provider",
      total_ips: 0,
      resolved: 0,
      unresolved: 0,
      countries: [],
    });
    vi.mocked(api.fetchGeoMarkers).mockResolvedValue({ provider: null, note: "none", count: 0, markers: [] });
    vi.mocked(api.fetchAiInsights).mockResolvedValue({
      generated_at: "2026-08-14T00:00:00+00:00",
      window_hours: 24,
      method: "rule-based",
      threat_summary: { conclusion: "observed", confidence: "low", evidence: {} },
      anomaly_detection: { conclusion: "none", anomalies: [], confidence: "low" },
      recommended_actions: [],
    });
    vi.mocked(api.fetchKnowledge).mockResolvedValue({ categories: [], articles: [], total: 0 });
    vi.mocked(api.fetchActiveThreatStories).mockResolvedValue([]);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("renders summary stats after loading", async () => {
    renderPage();

    expect(await screen.findByText("Critical Threats")).toBeInTheDocument();
    expect(screen.getByText("Active IOCs")).toBeInTheDocument();
  });

  it("shows the AI risk score value", async () => {
    renderPage();

    expect(await screen.findByText("42/100")).toBeInTheDocument();
  });

  it("shows an empty state when the summary is unavailable", async () => {
    vi.mocked(api.fetchDashboardSummary).mockResolvedValue(undefined as never);
    renderPage();

    expect(await screen.findByText("No data available")).toBeInTheDocument();
  });

  it("shows an error banner when loading fails", async () => {
    vi.mocked(api.fetchDashboardSummary).mockRejectedValue(new Error("api down"));
    renderPage();

    expect(await screen.findByText("Error: api down")).toBeInTheDocument();
  });
});