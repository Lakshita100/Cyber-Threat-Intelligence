import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen } from "@testing-library/react";
import AiInsightsPage from "./AiInsightsPage";
import * as api from "../api";

vi.mock("../api", async (importOriginal) => {
  const actual = await importOriginal<typeof api>();
  return {
    ...actual,
    fetchAiInsights: vi.fn(),
  };
});

const PAYLOAD: api.AiInsights = {
  generated_at: "2026-08-20T21:07:21+00:00",
  window_hours: 168,
  method: "deterministic",
  threat_summary: {
    conclusion: "7195 finding(s) in the last 168h across 10 indicator type(s) from 8 source(s).",
    confidence: "high",
    evidence: {
      total: 7195,
      severity_counts: { medium: 6861, critical: 40, high: 289 },
      type_counts: { domain: 5421, cve: 353, sha256: 433 },
      category_counts: { other: 5903, exploit: 362 },
      source_counts: { otx: 6027, "www.cisa.gov": 980 },
      unique_iocs: 6302,
      unique_sources: 8,
      critical_count: 40,
      high_count: 289,
      last_updated: "2026-08-20T18:13:13+00:00",
      max_risk: 94,
    },
  },
  risk_analysis: {
    conclusion: "Elevated threat activity detected.",
    confidence: "high",
    categories: [{ key: "exploit", count: 362, avg_risk: 62, max_risk: 94, critical_high_count: 40, percentage: 5 }],
    types: [{ key: "cve", count: 353, avg_risk: 60, max_risk: 94, critical_high_count: 35, percentage: 4.9 }],
    sources: [{ key: "otx", count: 6027, avg_risk: 55, max_risk: 94, critical_high_count: 300, percentage: 83.8 }],
  },
  ioc_prioritization: {
    conclusion: "Prioritize the following high-risk IOCs.",
    items: [
      {
        indicator_type: "cve",
        indicator_value: "CVE-2014-2321",
        occurrences: 1,
        max_risk: 93,
        severity: "high",
        last_seen: "2026-08-20T16:22:36+00:00",
        source_name: "otx",
        sources: ["otx"],
      },
    ],
    total: 6035,
    window: "168h",
    confidence: "high",
  },
  threat_correlation: {
    conclusion: "1 indicator(s) reported by multiple sources.",
    shared_indicators: [{ value: "1.2.3.4", sources: ["otx", "clearweb"], source_count: 2 }],
    confidence: "high",
  },
  anomaly_detection: {
    conclusion: "No significant anomalies detected.",
    anomalies: [],
    baseline: {
      current_total: 7195,
      previous_total: null,
      change_percent: null,
      current_critical_high: 329,
      previous_critical_high: null,
      current_window_hours: 168,
      baseline_window_hours: 168,
    },
    analyzed_findings: 7195,
    confidence: "low",
  },
  threat_actors: {
    available: false,
    note: "No evidence-backed actor attribution is available.",
    infrastructure_clusters: [
      {
        indicator_value: "45.84.107.174",
        indicator_type: "ipv4",
        indicator_count: 4,
        sources: ["darknet_paste", "clearweb"],
        source_count: 2,
        max_risk: 74,
        severity: "medium",
      },
    ],
  },
  campaigns: {
    available: false,
    note: "No campaign correlation is implemented.",
    clusters: [
      {
        event_id: "evt-001",
        indicator_count: 6,
        sources: ["darknet_paste"],
        source_count: 1,
        max_risk: 89,
        severity: "critical",
        first_seen: "2026-08-14T16:57:07+00:00",
        last_seen: "2026-08-14T17:57:07+00:00",
      },
    ],
  },
  recommended_actions: [
    {
      priority: "critical",
      reason: "40 critical finding(s) observed in the analysis window",
      action: "Investigate critical findings immediately and open a case.",
    },
  ],
  confidence: {
    risk_score: 94,
    risk_level: "critical",
    confidence_level: "high",
    reasons: ["7195 finding(s) analyzed in the window", "reported by 8 independent source(s)"],
  },
};

describe("AiInsightsPage", () => {
  beforeEach(() => {
    vi.mocked(api.fetchAiInsights).mockReset();
    vi.mocked(api.fetchAiInsights).mockResolvedValue(PAYLOAD);
  });

  it("renders real overview metrics after loading", async () => {
    render(<AiInsightsPage />);
    expect(await screen.findByText("Total Findings")).toBeInTheDocument();
    expect(screen.getAllByText("7,195").length).toBeGreaterThan(0);
    expect(screen.getByText("Unique IOCs")).toBeInTheDocument();
    expect(screen.getByText("6,302")).toBeInTheDocument();
  });

  it("never renders raw JS objects as [object Object]", async () => {
    render(<AiInsightsPage />);
    await screen.findByText("Total Findings");
    expect(document.body.textContent).not.toContain("[object Object]");
  });

  it("shows readable severity/type/category counts", async () => {
    render(<AiInsightsPage />);
    await screen.findByText("Total Findings");
    expect(screen.getByText("Critical")).toBeInTheDocument();
    expect(screen.getByText("High")).toBeInTheDocument();
    expect(screen.getByText("Medium")).toBeInTheDocument();
    expect(screen.getAllByText("CVE").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Domain").length).toBeGreaterThan(0);
  });

  it("renders the risk analysis table and IOC prioritization", async () => {
    render(<AiInsightsPage />);
    await screen.findByText("Total Findings");
    expect(screen.getByText("Risk Analysis & Category Prioritization")).toBeInTheDocument();
    expect(screen.getByText("CVE-2014-2321")).toBeInTheDocument();
  });

  it("renders anomaly baseline evidence (analysis actually ran)", async () => {
    render(<AiInsightsPage />);
    await screen.findByText("Total Findings");
    expect(screen.getByText("NO SIGNIFICANT ANOMALIES")).toBeInTheDocument();
    expect(screen.getByText(/Analyzed 7,195 findings across the last 168 hours/)).toBeInTheDocument();
  });

  it("shows transparent actor/campaign states with evidence clusters", async () => {
    render(<AiInsightsPage />);
    await screen.findByText("Total Findings");
    expect(screen.getByText("THREAT ACTOR ATTRIBUTION")).toBeInTheDocument();
    expect(screen.getByText("EMERGING ACTIVITY CLUSTERS")).toBeInTheDocument();
    expect(screen.getByText("45.84.107.174")).toBeInTheDocument();
  });

  it("renders an error state with retry when the API fails", async () => {
    vi.mocked(api.fetchAiInsights).mockRejectedValue(new Error("api down"));
    render(<AiInsightsPage />);
    expect(await screen.findByText("Unable to load this intelligence section")).toBeInTheDocument();
    expect(screen.getByText("Retry")).toBeInTheDocument();
  });

  it("renders an honest empty state when there is no data", async () => {
    vi.mocked(api.fetchAiInsights).mockResolvedValue({
      generated_at: "2026-08-14T00:00:00+00:00",
      window_hours: 24,
      method: "deterministic",
      threat_summary: { conclusion: "no activity", confidence: "none" },
      recommended_actions: [],
    } as api.AiInsights);
    render(<AiInsightsPage />);
    expect(
      await screen.findByText("No evidence available for this analysis window"),
    ).toBeInTheDocument();
  });
});