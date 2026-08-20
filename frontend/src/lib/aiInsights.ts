// Normalization layer for the AI Insights API response.
//
// Every component in the AI Insights workspace consumes ONLY the normalized
// structures produced here. Raw API shapes (nested objects, dicts, nulls,
// schema variations) are flattened and made safe so the UI never renders a
// JavaScript object directly and never crashes on missing data.

import { AiInsights, AiRiskRow } from "../api";

export interface MetricEntry {
  key: string;
  label: string;
  count: number;
}

export interface RiskRow {
  key: string;
  count: number;
  avgRisk: number | null;
  maxRisk: number | null;
  criticalHighCount: number;
  percentage: number;
}

export interface AnomalyItem {
  title: string;
  detail: string;
  magnitude: number | null;
  severity: string;
  confidence: string;
}

export interface InfrastructureCluster {
  indicatorValue: string;
  indicatorType: string | null;
  indicatorCount: number;
  sources: string[];
  sourceCount: number;
  maxRisk: number | null;
  severity: string | null;
}

export interface CampaignCluster {
  eventId: string;
  indicatorCount: number;
  sources: string[];
  sourceCount: number;
  maxRisk: number | null;
  severity: string | null;
  firstSeen: string | null;
  lastSeen: string | null;
}

export interface IocPriorityItem {
  indicatorType: string;
  indicatorValue: string;
  occurrences: number;
  maxRisk: number | null;
  severity: string;
  lastSeen: string | null;
  sourceName: string | null;
  sources: string[];
}

export interface NormalizedAiInsights {
  generatedAt: string | null;
  windowHours: number;
  method: string;
  threatSummaryConclusion: string;
  threatSummaryConfidence: string;
  overview: {
    totalFindings: number;
    criticalCount: number;
    highCount: number;
    mediumCount: number;
    lowCount: number;
    indicatorTypeCount: number;
    mostFrequentType: string | null;
    mostFrequentCategory: string | null;
    uniqueSources: number;
    uniqueIocs: number;
    lastUpdated: string | null;
    earliestSeen: string | null;
    maxRisk: number | null;
    avgRisk: number | null;
  };
  severityCounts: MetricEntry[];
  typeCounts: MetricEntry[];
  categoryCounts: MetricEntry[];
  sourceCounts: MetricEntry[];
  riskAnalysis: {
    conclusion: string;
    confidence: string;
    categories: RiskRow[];
    types: RiskRow[];
    sources: RiskRow[];
  };
  iocPrioritization: {
    conclusion: string;
    items: IocPriorityItem[];
    total: number;
    window: string;
    confidence: string;
  };
  threatCorrelation: {
    conclusion: string;
    sharedIndicators: Array<{ value: string; sources: string[]; sourceCount: number }>;
    confidence: string;
  };
  anomalies: AnomalyItem[];
  anomalySummary: {
    analyzedFindings: number;
    currentTotal: number;
    previousTotal: number | null;
    changePercent: number | null;
    currentCriticalHigh: number;
    previousCriticalHigh: number | null;
    currentWindowHours: number;
    baselineWindowHours: number;
  };
  threatActors: {
    available: boolean;
    note: string;
    infrastructureClusters: InfrastructureCluster[];
  };
  campaigns: {
    available: boolean;
    note: string;
    clusters: CampaignCluster[];
  };
  recommendations: Array<{ priority: string; reason: string; action: string }>;
  confidence: {
    riskScore: number | null;
    riskLevel: string;
    confidenceLevel: string;
    reasons: string[];
  };
}

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "none", "unknown"];

export function normalizeSeverity(value: unknown): string {
  const raw = typeof value === "string" ? value.toLowerCase().trim() : "";
  if (raw === "critical" || raw === "high" || raw === "medium" || raw === "low" || raw === "info" || raw === "none") {
    return raw;
  }
  return raw || "unknown";
}

export function normalizeIndicatorType(value: unknown): string {
  const raw = typeof value === "string" ? value.toLowerCase().replace(/[^a-z0-9]/g, "_") : "";
  switch (raw) {
    case "ipv4":
    case "ip_v4":
      return "IPv4";
    case "ipv6":
    case "ip_v6":
      return "IPv6";
    case "domain":
      return "Domain";
    case "url":
    case "uri":
    case "link":
      return "URL";
    case "hash":
    case "sha256":
    case "sha_256":
    case "sha-256":
    case "sha1":
    case "sha_1":
    case "sha-1":
    case "md5":
      return "Hash";
    case "email":
      return "Email";
    case "cve":
      return "CVE";
    case "onion":
      return "Onion";
    default:
      return raw || "Unknown";
  }
}

function num(value: unknown): number {
  const n = typeof value === "number" ? value : Number(value);
  return Number.isFinite(n) ? n : 0;
}

function countMapToEntries(
  counts: unknown,
  labelFn: (key: string) => string = (k) => k,
  sortByCount = true,
): MetricEntry[] {
  if (!counts || typeof counts !== "object" || Array.isArray(counts)) return [];
  return Object.entries(counts as Record<string, unknown>)
    .map(([key, count]) => ({ key, label: labelFn(key), count: num(count) }))
    .sort((a, b) => (sortByCount ? b.count - a.count : SEVERITY_ORDER.indexOf(a.key) - SEVERITY_ORDER.indexOf(b.key)))
    .filter((e) => e.count > 0);
}

function riskRowToNormalized(row: unknown): RiskRow {
  const r = (row ?? {}) as Partial<AiRiskRow>;
  return {
    key: typeof r.key === "string" ? r.key : "unknown",
    count: num(r.count),
    avgRisk: r.avg_risk != null ? num(r.avg_risk) : null,
    maxRisk: r.max_risk != null ? num(r.max_risk) : null,
    criticalHighCount: num(r.critical_high_count),
    percentage: num(r.percentage),
  };
}

function riskRowsToNormalized(rows: unknown): RiskRow[] {
  if (!Array.isArray(rows)) return [];
  return rows.map(riskRowToNormalized).sort((a, b) => (b.maxRisk ?? 0) - (a.maxRisk ?? 0) || b.count - a.count);
}

function str(value: unknown): string | null {
  if (value == null) return null;
  const s = String(value);
  return s.length ? s : null;
}

export function normalizeAiInsightsResponse(raw: AiInsights | null | undefined): NormalizedAiInsights {
  const r = (raw ?? {}) as Partial<AiInsights>;
  const summary = (r.threat_summary ?? {}) as Partial<AiInsights["threat_summary"]>;
  const evidence = (summary.evidence ?? {}) as Record<string, unknown>;

  const total = num(evidence.total);
  const severityCounts = countMapToEntries(evidence.severity_counts, normalizeSeverity, false);
  const typeCounts = countMapToEntries(evidence.type_counts, normalizeIndicatorType, true);
  const categoryCounts = countMapToEntries(evidence.category_counts, (k) => k.replace(/-/g, " "), true);
  const sourceCounts = countMapToEntries(evidence.source_counts, (k) => k, true);

  const criticalCount = num(evidence.critical_count) || severityCounts.find((s) => s.key === "critical")?.count || 0;
  const highCount = num(evidence.high_count) || severityCounts.find((s) => s.key === "high")?.count || 0;
  const mediumCount = severityCounts.find((s) => s.key === "medium")?.count ?? 0;
  const lowCount = severityCounts.find((s) => s.key === "low")?.count ?? 0;

  const riskAnalysisRaw = (r.risk_analysis ?? {}) as Partial<NonNullable<AiInsights["risk_analysis"]>>;
  const iocRaw = (r.ioc_prioritization ?? {}) as Partial<NonNullable<AiInsights["ioc_prioritization"]>>;
  const correlationRaw = (r.threat_correlation ?? {}) as Partial<NonNullable<AiInsights["threat_correlation"]>>;
  const anomalyRaw = (r.anomaly_detection ?? {}) as Partial<NonNullable<AiInsights["anomaly_detection"]>>;
  const baselineRaw = (anomalyRaw.baseline ?? {}) as Record<string, unknown>;
  const actorsRaw = (r.threat_actors ?? {}) as Partial<NonNullable<AiInsights["threat_actors"]>>;
  const campaignsRaw = (r.campaigns ?? {}) as Partial<NonNullable<AiInsights["campaigns"]>>;
  const confidenceRaw = (r.confidence ?? {}) as Partial<NonNullable<AiInsights["confidence"]>>;

  return {
    generatedAt: str(r.generated_at),
    windowHours: num(r.window_hours) || 0,
    method: str(r.method) ?? "",
    threatSummaryConclusion: str(summary.conclusion) ?? "No threat activity detected in the analysis window.",
    threatSummaryConfidence: str(summary.confidence) ?? "none",
    overview: {
      totalFindings: total,
      criticalCount,
      highCount,
      mediumCount,
      lowCount,
      indicatorTypeCount: typeCounts.length,
      mostFrequentType: typeCounts[0]?.label ?? null,
      mostFrequentCategory: categoryCounts[0]?.label ?? null,
      uniqueSources: num(evidence.unique_sources) || sourceCounts.length,
      uniqueIocs: num(evidence.unique_iocs),
      lastUpdated: str(evidence.last_updated),
      earliestSeen: str(evidence.earliest_seen),
      maxRisk: evidence.max_risk != null ? num(evidence.max_risk) : null,
      avgRisk: evidence.avg_risk != null ? num(evidence.avg_risk) : null,
    },
    severityCounts,
    typeCounts,
    categoryCounts,
    sourceCounts,
    riskAnalysis: {
      conclusion: str(riskAnalysisRaw.conclusion) ?? "No risk analysis available.",
      confidence: str(riskAnalysisRaw.confidence) ?? "none",
      categories: riskRowsToNormalized(riskAnalysisRaw.categories),
      types: riskRowsToNormalized(riskAnalysisRaw.types),
      sources: riskRowsToNormalized(riskAnalysisRaw.sources),
    },
    iocPrioritization: {
      conclusion: str(iocRaw.conclusion) ?? "No IOCs to prioritize.",
      items: (Array.isArray(iocRaw.items) ? iocRaw.items : [])
        .map((i) => {
          const item = (i ?? {}) as Partial<NonNullable<AiInsights["ioc_prioritization"]>["items"][number]>;
          return {
            indicatorType: normalizeIndicatorType(item.indicator_type),
            indicatorValue: str(item.indicator_value) ?? "",
            occurrences: num(item.occurrences),
            maxRisk: item.max_risk != null ? num(item.max_risk) : null,
            severity: normalizeSeverity(item.severity),
            lastSeen: str(item.last_seen),
            sourceName: str(item.source_name),
            sources: Array.isArray(item.sources) ? (item.sources as unknown[]).map(String) : [],
          };
        })
        .slice(0, 5),
      total: num(iocRaw.total),
      window: str(iocRaw.window) ?? "",
      confidence: str(iocRaw.confidence) ?? "none",
    },
    threatCorrelation: {
      conclusion: str(correlationRaw.conclusion) ?? "No cross-source correlation found.",
      sharedIndicators: (Array.isArray(correlationRaw.shared_indicators)
        ? correlationRaw.shared_indicators
        : []
      ).map((s) => {
        const item = (s ?? {}) as { value?: unknown; sources?: unknown; source_count?: unknown };
        return {
          value: str(item.value) ?? "",
          sources: Array.isArray(item.sources) ? (item.sources as unknown[]).map(String) : [],
          sourceCount: num(item.source_count),
        };
      }),
      confidence: str(correlationRaw.confidence) ?? "none",
    },
    anomalies: (Array.isArray(anomalyRaw.anomalies) ? anomalyRaw.anomalies : [])
      .map((a) => {
        const item = (a ?? {}) as unknown as Record<string, unknown>;
        return {
          title: str(item.title) ?? "Anomaly",
          detail: str(item.detail) ?? "",
          magnitude: item.magnitude != null ? num(item.magnitude) : null,
          severity: normalizeSeverity(item.severity),
          confidence: str(item.confidence) ?? "low",
        };
      })
      .slice(0, 6),
    anomalySummary: {
      analyzedFindings: num(anomalyRaw.analyzed_findings) || total,
      currentTotal: num(baselineRaw.current_total),
      previousTotal: baselineRaw.previous_total != null ? num(baselineRaw.previous_total) : null,
      changePercent: baselineRaw.change_percent != null ? num(baselineRaw.change_percent) : null,
      currentCriticalHigh: num(baselineRaw.current_critical_high),
      previousCriticalHigh: baselineRaw.previous_critical_high != null ? num(baselineRaw.previous_critical_high) : null,
      currentWindowHours: num(baselineRaw.current_window_hours),
      baselineWindowHours: num(baselineRaw.baseline_window_hours),
    },
    threatActors: {
      available: actorsRaw.available === true,
      note: str(actorsRaw.note) ?? "No evidence-backed actor attribution is currently available.",
      infrastructureClusters: (Array.isArray(actorsRaw.infrastructure_clusters)
        ? actorsRaw.infrastructure_clusters
        : []
      ).map((c) => {
        const item = (c ?? {}) as Record<string, unknown>;
        return {
          indicatorValue: str(item.indicator_value) ?? "",
          indicatorType: item.indicator_type != null ? normalizeIndicatorType(item.indicator_type) : null,
          indicatorCount: num(item.indicator_count),
          sources: Array.isArray(item.sources) ? (item.sources as unknown[]).map(String) : [],
          sourceCount: num(item.source_count),
          maxRisk: item.max_risk != null ? num(item.max_risk) : null,
          severity: item.severity != null ? normalizeSeverity(item.severity) : null,
        };
      }),
    },
    campaigns: {
      available: campaignsRaw.available === true,
      note: str(campaignsRaw.note) ?? "No campaign correlation is currently implemented.",
      clusters: (Array.isArray(campaignsRaw.clusters) ? campaignsRaw.clusters : []).map((c) => {
        const item = (c ?? {}) as Record<string, unknown>;
        return {
          eventId: str(item.event_id) ?? "",
          indicatorCount: num(item.indicator_count),
          sources: Array.isArray(item.sources) ? (item.sources as unknown[]).map(String) : [],
          sourceCount: num(item.source_count),
          maxRisk: item.max_risk != null ? num(item.max_risk) : null,
          severity: item.severity != null ? normalizeSeverity(item.severity) : null,
          firstSeen: str(item.first_seen),
          lastSeen: str(item.last_seen),
        };
      }),
    },
    recommendations: (Array.isArray(r.recommended_actions) ? r.recommended_actions : []).map((a) => {
      const item = (a ?? {}) as Record<string, unknown>;
      return {
        priority: str(item.priority) ?? "low",
        reason: str(item.reason) ?? "",
        action: str(item.action) ?? "",
      };
    }),
    confidence: {
      riskScore: confidenceRaw.risk_score != null ? num(confidenceRaw.risk_score) : null,
      riskLevel: normalizeSeverity(confidenceRaw.risk_level),
      confidenceLevel: str(confidenceRaw.confidence_level) ?? "none",
      reasons: Array.isArray(confidenceRaw.reasons) ? (confidenceRaw.reasons as unknown[]).map(String) : [],
    },
  };
}

export function fmtInt(value: number | null | undefined): string {
  if (value == null) return "—";
  return Number(value).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

export function fmtPct(value: number | null | undefined): string {
  if (value == null) return "—";
  return `${Number(value).toFixed(1)}%`;
}

export function fmtDate(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString();
}

export function fmtRelative(iso: string | null | undefined): string {
  if (!iso) return "never";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const delta = Math.max(0, Date.now() - d.getTime());
  const s = Math.floor(delta / 1000);
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}