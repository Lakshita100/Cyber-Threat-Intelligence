export interface Finding {
  id: number;
  event_id: string;
  source_name: string;
  source_type: string;
  source_url: string | null;
  record_id: string | null;
  indicator_type: string;
  indicator_value: string;
  defanged: string;
  confidence: number;
  enrichment: Record<string, unknown>;
  risk_score: number;
  severity: string;
  created_at: string;
}

export interface FindingsPage {
  count: number;
  items: Finding[];
}

export interface Summary {
  total: number;
  by_severity: Record<string, number>;
  by_type: Record<string, number>;
  top_cvss: Array<{
    indicator_value: string;
    risk_score: number;
    severity: string;
    created_at: string;
  }>;
}

export interface FindingsQuery {
  severity?: string;
  indicator_type?: string;
  limit?: number;
  offset?: number;
}

const BASE = "/api";

async function getJson<T>(path: string): Promise<T> {
  const res = await fetch(BASE + path);
  if (!res.ok) {
    throw new Error(`GET ${path} -> ${res.status} ${res.statusText}`);
  }
  return res.json() as Promise<T>;
}

export function fetchFindings(query: FindingsQuery): Promise<FindingsPage> {
  const params = new URLSearchParams();
  if (query.severity) params.set("severity", query.severity);
  if (query.indicator_type) params.set("indicator_type", query.indicator_type);
  if (query.limit != null) params.set("limit", String(query.limit));
  if (query.offset != null) params.set("offset", String(query.offset));
  const qs = params.toString();
  return getJson<FindingsPage>(`/findings${qs ? `?${qs}` : ""}`);
}

export function fetchFinding(id: number): Promise<Finding> {
  return getJson<Finding>(`/findings/${id}`);
}

export function fetchSummary(): Promise<Summary> {
  return getJson<Summary>("/findings/summary");
}

export const SEVERITIES = ["critical", "high", "medium", "low", "info", "none"] as const;

export function severityColor(severity: string): string {
  switch (severity) {
    case "critical":
      return "#dc2626";
    case "high":
      return "#ea580c";
    case "medium":
      return "#ca8a04";
    case "low":
      return "#2563eb";
    default:
      return "#6b7280";
  }
}

export function formatTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString();
}

export function isDefanged(value: string): boolean {
  return value.includes("[") || value.includes("]");
}

export function defangDisplay(value: string): string {
  return value;
}
