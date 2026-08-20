import { describe, expect, it } from "vitest";
import { AiInsights } from "../api";
import { normalizeAiInsightsResponse, normalizeIndicatorType, normalizeSeverity } from "./aiInsights";

const REAL_SHAPED_PAYLOAD: AiInsights = {
  generated_at: "2026-08-20T21:07:21.896044+00:00",
  window_hours: 168,
  method: "deterministic evidence-based analysis (no LLM backend)",
  threat_summary: {
    conclusion: "7195 finding(s) in the last 168h across 10 indicator type(s) from 8 source(s).",
    confidence: "high",
    evidence: {
      total: 7195,
      severity_counts: { medium: 6861, critical: 40, high: 289, none: 3 },
      type_counts: { domain: 5421, url: 532, sha256: 433, cve: 353, md5: 200, sha1: 130, ipv4: 89, ipv6: 17, email: 10, onion: 8 },
      category_counts: { other: 5903, exploit: 362, infrastructure: 106, phishing: 16 },
      source_counts: { otx: 6027, "www.cisa.gov": 980, darkweb: 74 },
      unique_iocs: 6302,
      unique_sources: 8,
      critical_count: 40,
      high_count: 289,
      last_updated: "2026-08-20T18:13:13.03249+00:00",
      earliest_seen: "2026-08-14T16:57:07.260101+00:00",
      avg_risk: 0.62,
      max_risk: 94,
    },
  },
  risk_analysis: {
    conclusion: "Elevated threat activity detected.",
    confidence: "high",
    categories: [
      { key: "exploit", count: 362, avg_risk: 62, max_risk: 94, critical_high_count: 40, percentage: 5.0 },
    ],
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
    conclusion: "2 indicator(s) reported by multiple sources.",
    shared_indicators: [
      { value: "1.2.3.4", sources: ["otx", "clearweb"], source_count: 2 },
    ],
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

describe("normalizeAiInsightsResponse", () => {
  it("transforms a real-shaped payload into the stable view model", () => {
    const n = normalizeAiInsightsResponse(REAL_SHAPED_PAYLOAD);

    expect(n.overview.totalFindings).toBe(7195);
    expect(n.overview.uniqueIocs).toBe(6302);
    expect(n.overview.uniqueSources).toBe(8);
    expect(n.overview.criticalCount).toBe(40);
    expect(n.overview.highCount).toBe(289);
    expect(n.overview.mostFrequentType).toBe("Domain");
    expect(n.overview.lastUpdated).toContain("2026-08-20");
  });

  it("produces readable severity entries ordered by severity", () => {
    const n = normalizeAiInsightsResponse(REAL_SHAPED_PAYLOAD);
    expect(n.severityCounts.map((s) => s.key)).toEqual(["critical", "high", "medium", "none"]);
    expect(n.severityCounts.find((s) => s.key === "critical")?.count).toBe(40);
  });

  it("normalizes indicator type labels", () => {
    const n = normalizeAiInsightsResponse(REAL_SHAPED_PAYLOAD);
    const types = Object.fromEntries(n.typeCounts.map((t) => [t.label, t.count]));
    expect(types["Domain"]).toBe(5421);
    expect(types["CVE"]).toBe(353);
    const hashTotal = n.typeCounts
      .filter((t) => t.label === "Hash")
      .reduce((a, b) => a + b.count, 0);
    expect(hashTotal).toBe(433 + 200 + 130);
  });

  it("keeps risk analysis rows with real risk metrics", () => {
    const n = normalizeAiInsightsResponse(REAL_SHAPED_PAYLOAD);
    expect(n.riskAnalysis.categories[0].key).toBe("exploit");
    expect(n.riskAnalysis.categories[0].maxRisk).toBe(94);
    expect(n.iocPrioritization.items[0].indicatorValue).toBe("CVE-2014-2321");
  });

  it("never yields a JS object as a display value", () => {
    const n = normalizeAiInsightsResponse(REAL_SHAPED_PAYLOAD);
    const json = JSON.stringify(n);
    expect(json).not.toContain("[object Object]");
  });

  it("handles null and missing payloads without crashing", () => {
    const n = normalizeAiInsightsResponse(null);
    expect(n.overview.totalFindings).toBe(0);
    expect(n.severityCounts).toEqual([]);
    expect(n.riskAnalysis.categories).toEqual([]);
    expect(n.recommendations).toEqual([]);
    expect(n.anomalies).toEqual([]);
    expect(n.threatActors.infrastructureClusters).toEqual([]);
  });

  it("handles a partial / minimal payload", () => {
    const n = normalizeAiInsightsResponse({
      generated_at: "2026-08-14T00:00:00+00:00",
      window_hours: 24,
      method: "rule-based",
      threat_summary: { conclusion: "observed", confidence: "low" },
      anomaly_detection: { conclusion: "none", confidence: "low" },
      recommended_actions: [],
    } as AiInsights);
    expect(n.overview.totalFindings).toBe(0);
    expect(n.anomalySummary.analyzedFindings).toBe(0);
    expect(n.confidence.confidenceLevel).toBe("none");
  });
});

describe("type/severity normalization", () => {
  it("normalizes indicator type variants", () => {
    expect(normalizeIndicatorType("ipv4")).toBe("IPv4");
    expect(normalizeIndicatorType("IPv6")).toBe("IPv6");
    expect(normalizeIndicatorType("sha-256")).toBe("Hash");
    expect(normalizeIndicatorType("sha256")).toBe("Hash");
    expect(normalizeIndicatorType("md5")).toBe("Hash");
    expect(normalizeIndicatorType("uri")).toBe("URL");
    expect(normalizeIndicatorType("cve")).toBe("CVE");
    expect(normalizeIndicatorType("onion")).toBe("Onion");
  });

  it("normalizes severity variants", () => {
    expect(normalizeSeverity("CRITICAL")).toBe("critical");
    expect(normalizeSeverity("High")).toBe("high");
    expect(normalizeSeverity(undefined)).toBe("unknown");
  });
});