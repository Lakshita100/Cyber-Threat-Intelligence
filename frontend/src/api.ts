// API client for the OSINT CTI platform.

export interface Finding {
  id: number;
  event_id: string;
  source_name: string;
  source_type: string;
  source_url: string | null;
  record_id: string | null;
  indicator_type: string;
  indicator_value: string;
  defanged: boolean;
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
  source_name?: string;
  event_id?: string;
  limit?: number;
  offset?: number;
}

// ---------------------------------------------------------------------------
// Level 5: dashboard
// ---------------------------------------------------------------------------

export interface DashboardSummary {
  total_findings: number;
  critical_threats: number;
  active_iocs: number;
  malicious_ips: number;
  suspicious_urls: number;
  threat_reports: number;
  ai_risk_score: number | null;
  ai_risk_score_max: number | null;
  ai_risk_score_avg: number | null;
  last_updated: string | null;
}

export interface TrendPoint {
  time: string;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface Distribution {
  total: number;
  by_type: Array<{ key: string; count: number }>;
  by_severity: Array<{ key: string; count: number }>;
}

export interface TopIoc {
  indicator_type: string;
  indicator_value: string;
  occurrences: number;
  max_risk: number | null;
  severity: string;
  last_seen: string | null;
  source_name: string | null;
  sources?: string[];
}

export interface TopIocResponse {
  items: TopIoc[];
  total: number;
  limit: number;
  window: string;
}

// ---------------------------------------------------------------------------
// Level 5: IOC search + investigation
// ---------------------------------------------------------------------------

export interface IocSearchResult {
  count: number;
  items: Array<{
    id: number;
    event_id: string;
    source_name: string;
    source_type: string;
    source_url: string | null;
    record_id: string | null;
    indicator_type: string;
    indicator_value: string;
    defanged: boolean;
    confidence: number;
    risk_score: number;
    severity: string;
    created_at: string;
  }>;
  detected_type?: string | null;
  normalized?: string;
}

export interface IocTypeStat {
  type: string;
  count: number;
  examples: string[];
}

export interface RecentIoc {
  indicator_type: string;
  indicator_value: string;
  occurrences: number;
  risk_score: number | null;
  severity: string | null;
  sources: string[];
  source_name: string | null;
  last_seen: string | null;
}

export interface IocStats {
  total_iocs: number;
  total_findings: number;
  by_type: IocTypeStat[];
  recent: RecentIoc[];
}

export interface IocSuggestion {
  indicator_type: string;
  indicator_value: string;
  occurrences: number;
  max_risk: number | null;
  last_seen: string | null;
}

export interface IocDetail {
  indicator: { type: string; value: string };
  found: boolean;
  findings: Finding[];
  first_seen: string | null;
  last_seen: string | null;
  sources: string[];
  distinct_sources: number;
  max_risk: number | null;
  max_risk_severity: string | null;
  best_confidence: number | null;
  related_types: string[];
  finding_count: number;
}

// ---------------------------------------------------------------------------
// Level 5: threat feed
// ---------------------------------------------------------------------------

export interface ThreatEvent {
  event_id: string;
  source_name: string;
  source_type: string;
  source_url: string | null;
  record_id: string | null;
  title: string;
  description: string;
  severity: string;
  created_at: string;
  indicator_count: number;
  indicators?: Finding[];
}

export interface ThreatFeedPage {
  count: number;
  items: ThreatEvent[];
}

export interface ThreatFeedStatistics {
  total_events: number;
  total_stories: number;
  critical_high_count: number;
  last_updated: string | null;
  story_source?: "postgresql" | "neo4j";
}

export interface ThreatFeedResponse {
  stories: ThreatStoryListPage;
  events: ThreatFeedPage;
  statistics: ThreatFeedStatistics;
}

// ---------------------------------------------------------------------------
// Level 5: alerts
// ---------------------------------------------------------------------------

export interface Alert {
  id: number;
  finding_id: number;
  title: string;
  indicator_type: string;
  indicator_value: string;
  severity: string;
  reason: string;
  source_name: string;
  status: string;
  created_at: string;
  resolved_at: string | null;
}

export interface AlertsPage {
  count: number;
  items: Alert[];
}

// ---------------------------------------------------------------------------
// Level 5: reports
// ---------------------------------------------------------------------------

export interface Report {
  id: number;
  report_type: string;
  title: string;
  period_start: string | null;
  period_end: string | null;
  created_at?: string;
  content: Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// Level 5: knowledge base + research
// ---------------------------------------------------------------------------

export interface KnowledgeCategory {
  key: string;
  name: string;
  description?: string;
  count?: number;
}

export interface KnowledgeArticle {
  id: string;
  category: string;
  title: string;
  summary: string;
  body?: string;
  references?: string[];
}

export interface KnowledgeCatalog {
  categories: KnowledgeCategory[];
  articles: KnowledgeArticle[];
  total: number;
}

export interface ResearchCategory {
  name: string;
  items: Array<{
    id: string;
    name: string;
    url: string;
    description: string;
    integrated: boolean;
  }>;
}

export interface ResearchCatalog {
  categories: ResearchCategory[];
  total: number;
}

// ---------------------------------------------------------------------------
// Level 5: AI insights
// ---------------------------------------------------------------------------

export interface AiRiskRow {
  key: string;
  count: number;
  avg_risk: number | null;
  max_risk: number | null;
  critical_high_count: number;
  percentage: number;
}

export interface AiAnomaly {
  title: string;
  detail: string;
  magnitude: number | null;
  severity: string;
  confidence: string;
}

export interface AiInsights {
  generated_at: string;
  window_hours: number;
  method: string;
  threat_summary: {
    conclusion: string;
    confidence: string;
    evidence?: {
      total?: number;
      severity_counts?: Record<string, number>;
      type_counts?: Record<string, number>;
      category_counts?: Record<string, number>;
      source_counts?: Record<string, number>;
      unique_iocs?: number;
      unique_sources?: number;
      critical_count?: number;
      high_count?: number;
      last_updated?: string | null;
      earliest_seen?: string | null;
      avg_risk?: number | null;
      max_risk?: number | null;
    };
  };
  risk_analysis?: {
    conclusion: string;
    confidence: string;
    categories: AiRiskRow[];
    types: AiRiskRow[];
    sources: AiRiskRow[];
  };
  ioc_prioritization?: {
    conclusion: string;
    items: TopIoc[];
    total: number;
    window: string;
    confidence: string;
  };
  threat_correlation?: {
    conclusion: string;
    shared_indicators: Array<{ value: string; sources: string[]; source_count: number }>;
    confidence: string;
  };
  anomaly_detection?: {
    conclusion: string;
    anomalies?: AiAnomaly[];
    baseline?: {
      current_total?: number;
      previous_total?: number | null;
      change_percent?: number | null;
      current_critical_high?: number;
      previous_critical_high?: number | null;
      current_window_hours?: number;
      baseline_window_hours?: number;
    };
    analyzed_findings?: number;
    confidence: string;
  };
  threat_actors?: {
    available: boolean;
    note: string;
    infrastructure_clusters: Array<{
      indicator_value: string;
      indicator_type: string | null;
      indicator_count: number;
      sources: string[];
      source_count: number;
      max_risk: number | null;
      severity: string | null;
    }>;
  };
  campaigns?: {
    available: boolean;
    note: string;
    clusters: Array<{
      event_id: string;
      indicator_count: number;
      sources: string[];
      source_count: number;
      max_risk: number | null;
      severity: string | null;
      first_seen: string | null;
      last_seen: string | null;
    }>;
  };
  recommended_actions?: Array<{ priority: string; reason: string; action: string }>;
  confidence?: {
    risk_score: number | null;
    risk_level: string;
    confidence_level: string;
    reasons: string[];
  };
}

// ---------------------------------------------------------------------------
// Level 5: cases + investigations + notes
// ---------------------------------------------------------------------------

export interface CaseItem {
  id: number;
  case_id: number;
  item_type: string;
  item_ref: string;
  note: string;
  created_at: string;
}

export interface Case {
  id: number;
  title: string;
  description: string;
  analyst: string;
  status: string;
  created_at: string;
  updated_at: string | null;
  items?: CaseItem[];
}

export interface Investigation {
  id: number;
  title: string;
  ioc_type: string | null;
  ioc_value: string | null;
  finding_id: number | null;
  notes: string;
  analyst: string;
  created_at: string;
  updated_at: string | null;
}

export interface Note {
  id: number;
  target_type: string;
  target_id: string;
  content: string;
  author: string;
  created_at: string;
}

// ---------------------------------------------------------------------------
// Level 5: geo + global search + settings
// ---------------------------------------------------------------------------

export interface GeoDistribution {
  provider: string | null;
  note: string;
  total_ips: number;
  resolved: number;
  unresolved: number;
  countries: Array<{ country: string; count: number }>;
}

export interface SearchResult {
  type: string;
  title: string;
  subtitle: string;
  ref: { kind: string; id: number | string };
  score: number | null;
  ioc?: { type?: string; value?: string };
}

export interface GlobalSearchPage {
  query: string;
  results: SearchResult[];
  total: number;
}

export interface CollectorInfo {
  name: string;
  enabled: boolean;
  feed_url?: string;
  feed_urls?: string[];
  schedule_interval_seconds?: number;
  source_type: string;
}

// ---------------------------------------------------------------------------
// Collector run / status
// ---------------------------------------------------------------------------

export interface CollectorRunResult {
  collector: string;
  status: string;
  task_id: string | null;
  message: string | null;
}

export interface CollectorRunResponse {
  status: string;
  collector: string;
  task_id: string | null;
  message: string | null;
}

export interface CollectorRunAllResponse {
  status: string;
  queued: number;
  skipped: number;
  failed: number;
  results: CollectorRunResult[];
}

export interface CollectorStatusInfo {
  name: string;
  enabled: boolean;
  task_name: string;
  status: string;
  started_at: string | null;
  completed_at: string | null;
  duration_seconds: number | null;
  items_collected: number | null;
  task_id: string | null;
  error: string | null;
  schedule_interval_seconds: number | null;
  source_type: string | null;
  feed_url: string | null;
}

export interface CollectorStatusResponse {
  collectors: CollectorStatusInfo[];
}

export function runCollector(collectorName: string): Promise<CollectorRunResponse> {
  return request<CollectorRunResponse>(`/collectors/${encodeURIComponent(collectorName)}/run`, {
    method: "POST",
  });
}

export function runAllCollectors(): Promise<CollectorRunAllResponse> {
  return request<CollectorRunAllResponse>("/collectors/run-all", {
    method: "POST",
  });
}

export function fetchCollectorStatuses(): Promise<CollectorStatusResponse> {
  return request<CollectorStatusResponse>("/collectors/status");
}

// ---------------------------------------------------------------------------
// correlation graph
// ---------------------------------------------------------------------------

export interface GraphNeighbor {
  entity_type: string;
  entity_id: string;
  label: string;
  relationship: string | null;
  properties: Record<string, unknown>;
}

export interface GraphResponse {
  entity_type: string;
  entity_id: string;
  depth: number;
  neighbors: GraphNeighbor[];
}

// ---------------------------------------------------------------------------
// Level 6: threat stories (Threat DNA)
// ---------------------------------------------------------------------------

export interface ThreatStory {
  id: number;
  title: string;
  status: string;
  first_seen: string | null;
  last_seen: string | null;
  overall_risk: number | null;
  overall_confidence: number | null;
  created_at: string | null;
  updated_at: string | null;
  finding_count: number;
  entity_count: number;
  source_count: number;
}

export interface ThreatStoryListPage {
  count: number;
  items: ThreatStory[];
}

// ---------------------------------------------------------------------------
// Level 6: graph-derived threat stories (from Neo4j clusters)
// ---------------------------------------------------------------------------

export interface GraphStoryIndicator {
  type: string;
  value: string;
  risk: number | null;
  severity: string | null;
  confidence: number | null;
  first_seen: string | null;
  last_seen: string | null;
  event_count: number;
}

export interface GraphStoryEvent {
  event_id: string;
  source_name: string;
  source_type: string;
  collected_at: string | null;
  severity: string;
  risk_score: number | null;
}

export interface GraphStorySource {
  name: string;
  type: string;
  event_count: number;
  first_seen: string | null;
  last_seen: string | null;
}

export interface GraphStoryCve {
  cve_id: string;
  cvss: number | null;
  severity: string | null;
  description: string | null;
  published: string | null;
}

export interface GraphStoryTechnique {
  technique_id: string;
  name: string | null;
  indicators: string[];
}

export interface GraphStoryTimeline {
  event_id: string;
  source_name: string;
  severity: string;
  collected_at: string | null;
}

export interface GraphStory {
  id: string;
  title: string;
  status: string;
  risk_score: number;
  confidence_score: number;
  first_seen: string | null;
  last_seen: string | null;
  event_count: number;
  indicator_count: number;
  source_count: number;
  cve_count: number;
  events: GraphStoryEvent[];
  indicators: GraphStoryIndicator[];
  sources: GraphStorySource[];
  cves: GraphStoryCve[];
  techniques: GraphStoryTechnique[];
  timeline: GraphStoryTimeline[];
  correlation_reasons: string[];
  data_source: string;
}

export interface GraphStoryListPage {
  stories: GraphStory[];
  total: number;
  generated_at: string;
  data_source: { neo4j: boolean; postgresql: boolean; nvd: boolean };
}

export interface GraphHealth {
  status: string;
  neo4j_connected: boolean;
  neo4j_nodes: number;
  neo4j_relationships: number;
  node_counts: Record<string, number>;
  relationship_counts: Record<string, number>;
  candidate_clusters: number;
}

export interface ThreatStorySummary {
  text: string;
  confirmed: Array<{
    statement: string;
    source: string | null;
    relationship_type: string;
  }>;
  potential: Array<{
    statement: string;
    source: string | null;
    relationship_type: string;
  }>;
  finding_count: number;
  indicator_type_count: number;
  source_count: number;
}

export interface ThreatStoryEntity {
  indicator_type: string;
  indicator_value: string;
  risk: number | null;
  first_seen: string | null;
  last_seen: string | null;
  source_count: number;
  sources: string[];
  finding_count: number;
}

export interface ThreatStoryEvidence {
  indicator_type: string;
  indicator_value: string;
  relationship_type: string;
  relationship_strength: number;
  relationship_status: string;
  source_name: string;
  evidence: string;
  first_seen: string | null;
  last_seen: string | null;
}

export interface ThreatStoryFinding {
  finding_id: number;
  event_id: string;
  source_name: string;
  source_type: string;
  source_url: string | null;
  indicator_type: string;
  indicator_value: string;
  risk_score: number | null;
  confidence: number | null;
  severity: string;
  observed_at: string | null;
}

export interface ThreatStoryDetail extends ThreatStory {
  summary: ThreatStorySummary;
  entities: ThreatStoryEntity[];
  evidence: ThreatStoryEvidence[];
  findings: ThreatStoryFinding[];
  risk_explanation: {
    base_risk: number;
    multi_source_bonus: number;
    correlation_bonus: number;
    recency_bonus: number;
    final_risk: number;
    finding_count: number;
    source_count: number;
    indicator_type_count: number;
  };
  confidence_explanation: {
    confidence_score: number;
    reasons: string[];
    independent_sources: number;
    confirmed_relationships: number;
    provenance_completeness: number;
    average_relationship_strength: number;
  };
}

export interface ThreatStoryTimelineEvent {
  id: number;
  event_type: string;
  entity_type: string | null;
  entity_value: string | null;
  source_name: string;
  finding_id: number | null;
  risk_before: number | null;
  risk_after: number | null;
  confidence_before: number | null;
  confidence_after: number | null;
  detail: string;
  created_at: string | null;
}

export interface ThreatStoryTimeline {
  investigation_id: number;
  events: ThreatStoryTimelineEvent[];
}

export interface StoryGraphNode {
  id: string;
  label: string;
  type: string;
  kind: string;
  risk?: number | null;
  source?: string;
}

export interface StoryGraphEdge {
  from: string;
  to: string;
  relationship: string;
  confidence: string;
  source: string;
  evidence: string;
}

export interface StoryGraph {
  investigation_id: number;
  available: boolean;
  note: string;
  nodes: StoryGraphNode[];
  edges: StoryGraphEdge[];
}

// ---------------------------------------------------------------------------
// client
// ---------------------------------------------------------------------------

const BASE = "/api";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(BASE + path, init);
  if (!res.ok) {
    let detail = `${res.status} ${res.statusText}`;
    try {
      const body = (await res.json()) as { detail?: unknown };
      if (typeof body.detail === "string") {
        detail = body.detail;
      } else if (Array.isArray(body.detail)) {
        detail = body.detail
          .map((d) =>
            typeof d === "object" && d !== null && "msg" in d ? String((d as { msg: unknown }).msg) : String(d),
          )
          .join("; ");
      } else if (body.detail != null) {
        detail = JSON.stringify(body.detail);
      }
    } catch {
      // ignore parse errors
    }
    throw new Error(`GET ${path} -> ${detail}`);
  }
  return res.json() as Promise<T>;
}

function queryString(params: Record<string, string | number | undefined | null>): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : "";
}

export function fetchFindings(query: FindingsQuery): Promise<FindingsPage> {
  return request<FindingsPage>(`/findings${queryString(query as Record<string, string | number | undefined>)}`);
}

export function fetchFinding(id: number): Promise<Finding> {
  return request<Finding>(`/findings/${id}`);
}

export function fetchSummary(): Promise<Summary> {
  return request<Summary>("/findings/summary");
}

export function fetchDashboardSummary(): Promise<DashboardSummary> {
  return request<DashboardSummary>("/dashboard/summary");
}

export function fetchDashboardTrends(hours: number): Promise<TrendPoint[]> {
  return request<TrendPoint[]>(`/dashboard/trends${queryString({ hours })}`);
}

export function fetchDashboardDistribution(): Promise<Distribution> {
  return request<Distribution>("/dashboard/distribution");
}

export function fetchDashboardTopIocs(
  limit = 10,
  indicatorType?: string,
  hours = 24,
): Promise<TopIocResponse> {
  return request<TopIocResponse>(
    `/dashboard/top-iocs${queryString({ limit, indicator_type: indicatorType, hours })}`,
  );
}

export function fetchDashboardRecent(limit = 10): Promise<Finding[]> {
  return request<Finding[]>(`/dashboard/recent${queryString({ limit })}`);
}

export function searchIocs(
  q: string,
  indicatorType?: string,
  limit = 20,
): Promise<IocSearchResult> {
  return request<IocSearchResult>(
    `/iocs/search${queryString({ q, indicator_type: indicatorType, limit })}`,
  );
}

export function fetchIocStats(): Promise<IocStats> {
  return request<IocStats>("/iocs/stats");
}

export function fetchIocSuggestions(q: string, limit = 8): Promise<{ items: IocSuggestion[] }> {
  return request<{ items: IocSuggestion[] }>(`/iocs/suggest${queryString({ q, limit })}`);
}

export function fetchIocDetail(type: string, value: string): Promise<IocDetail> {
  return request<IocDetail>(`/iocs/${encodeURIComponent(type)}/${encodeURIComponent(value)}`);
}

export function fetchThreats(
  params: { severity?: string; source_type?: string; source_name?: string; limit?: number; offset?: number } = {},
): Promise<ThreatFeedPage> {
  return request<ThreatFeedPage>(`/threats${queryString(params)}`);
}

export function fetchThreat(eventId: string, sourceName?: string): Promise<ThreatEvent> {
  return request<ThreatEvent>(`/threats/${encodeURIComponent(eventId)}${queryString({ source_name: sourceName })}`);
}

export function fetchThreatFeed(
  params: { severity?: string; source_type?: string; limit?: number; offset?: number; story_limit?: number } = {},
): Promise<ThreatFeedResponse> {
  return request<ThreatFeedResponse>(`/threats/feed${queryString(params)}`);
}

export function fetchAlerts(
  params: { severity?: string; status?: string; limit?: number; offset?: number } = {},
): Promise<AlertsPage> {
  return request<AlertsPage>(`/alerts${queryString(params)}`);
}

export function fetchUnresolvedAlerts(): Promise<{ count: number }> {
  return request<{ count: number }>("/alerts/unresolved-count");
}

export function updateAlertStatus(id: number, status: string): Promise<Alert> {
  return request<Alert>(`/alerts/${id}${queryString({ status })}`, { method: "PATCH" });
}

export function generateReport(
  params: { report_type: string; hours?: number; ioc_type?: string; ioc_value?: string; title?: string },
): Promise<Report> {
  return request<Report>(`/reports${queryString(params)}`, { method: "POST" });
}

export function fetchReports(): Promise<Report[]> {
  return request<Report[]>("/reports");
}

export function fetchReport(id: number): Promise<Report> {
  return request<Report>(`/reports/${id}`);
}

export function fetchReportCsv(id: number): Promise<string> {
  return request<string>(`/reports/${id}/export`);
}

export function fetchKnowledge(): Promise<KnowledgeCatalog> {
  return request<KnowledgeCatalog>("/knowledge");
}

export function fetchKnowledgeArticle(id: string): Promise<KnowledgeArticle> {
  return request<KnowledgeArticle>(`/knowledge/${id}`);
}

export function searchKnowledge(q: string): Promise<{ categories: KnowledgeCategory[]; articles: KnowledgeArticle[]; total: number }> {
  return request(`/knowledge${queryString({ q })}`);
}

export function fetchResearch(): Promise<ResearchCatalog> {
  return request<ResearchCatalog>("/research");
}

export function fetchAiInsights(hours = 24): Promise<AiInsights> {
  return request<AiInsights>(`/ai/insights${queryString({ hours })}`);
}

export function fetchAiIocExplanation(type: string, value: string): Promise<{ conclusion: string; confidence: string; evidence: string[] }> {
  return request(`/ai/ioc/${encodeURIComponent(type)}/${encodeURIComponent(value)}`);
}

export function fetchCases(status?: string): Promise<Case[]> {
  return request<Case[]>(`/cases${queryString({ status })}`);
}

export function createCase(title: string, description = ""): Promise<Case> {
  return request<Case>(`/cases${queryString({ title, description })}`, { method: "POST" });
}

export function fetchCase(id: number): Promise<Case> {
  return request<Case>(`/cases/${id}`);
}

export function updateCaseStatus(id: number, status: string): Promise<Case> {
  return request<Case>(`/cases/${id}${queryString({ status })}`, { method: "PATCH" });
}

export function addCaseItem(id: number, itemType: string, itemRef: string, note = ""): Promise<CaseItem> {
  return request<CaseItem>(`/cases/${id}/items${queryString({ item_type: itemType, item_ref: itemRef, note })}`, {
    method: "POST",
  });
}

export function fetchInvestigations(): Promise<Investigation[]> {
  return request<Investigation[]>("/investigations");
}

export function createInvestigation(
  title: string,
  opts: { ioc_type?: string; ioc_value?: string; finding_id?: number; notes?: string } = {},
): Promise<Investigation> {
  return request<Investigation>(`/investigations${queryString({ title, ...opts })}`, { method: "POST" });
}

export function fetchInvestigation(id: number): Promise<Investigation> {
  return request<Investigation>(`/investigations/${id}`);
}

export function fetchNotes(targetType: string, targetId: string): Promise<Note[]> {
  return request<Note[]>(`/notes${queryString({ target_type: targetType, target_id: targetId })}`);
}

export function createNote(targetType: string, targetId: string, content: string): Promise<Note> {
  return request<Note>(`/notes${queryString({ target_type: targetType, target_id: targetId, content })}`, {
    method: "POST",
  });
}

export function fetchGeoDistribution(): Promise<GeoDistribution> {
  return request<GeoDistribution>("/geo/distribution");
}

export interface GeoMarker {
  id: string;
  ioc: string;
  type: string;
  severity: string;
  risk_score: number | null;
  source: string;
  event_id: string;
  country: string;
  country_code: string | null;
  city: string | null;
  region: string | null;
  latitude: number;
  longitude: number;
  detected_at: string;
}

export interface GeoMarkersResponse {
  provider: string | null;
  note: string;
  count: number;
  markers: GeoMarker[];
}

export function fetchGeoMarkers(): Promise<GeoMarkersResponse> {
  return request<GeoMarkersResponse>("/geo/markers");
}

export function globalSearch(q: string, limit = 10): Promise<GlobalSearchPage> {
  return request<GlobalSearchPage>(`/search${queryString({ q, limit })}`);
}

export function fetchCollectors(): Promise<CollectorInfo[]> {
  return request<CollectorInfo[]>("/settings/collectors");
}

export interface DataSource {
  id: string;
  name: string;
  source_type: string | null;
  status: string;
  url: string | null;
  created_at: string | null;
  last_seen_at?: string | null;
}

export function fetchDataSources(): Promise<DataSource[]> {
  return request<DataSource[]>("/sources");
}

export function fetchGraphNeighbors(
  entityType: string,
  entityId: string,
): Promise<GraphResponse> {
  return request<GraphResponse>(
    `/correlations/graph/${encodeURIComponent(entityType)}/${encodeURIComponent(entityId)}/neighbors`,
  );
}

export function fetchFindingRelations(findingId: number): Promise<{ relations: unknown[]; derived: unknown[] }> {
  return request(`/findings/${findingId}/related`);
}

export interface ThreatStoriesQuery {
  limit?: number;
  offset?: number;
  status?: string;
  min_risk?: number;
  max_risk?: number;
  search?: string;
  source?: string;
  date_from?: string;
  date_to?: string;
}

export function fetchThreatStories(params: ThreatStoriesQuery = {}): Promise<ThreatStoryListPage> {
  return request<ThreatStoryListPage>(
    `/threat-stories${queryString(params as Record<string, string | number | undefined>)}`,
  );
}

export function fetchActiveThreatStories(limit = 5): Promise<ThreatStory[]> {
  return request<ThreatStory[]>(`/threat-stories/active${queryString({ limit })}`);
}

export function fetchThreatStory(id: number): Promise<ThreatStoryDetail> {
  return request<ThreatStoryDetail>(`/threat-stories/${id}`);
}

export function fetchThreatStoryTimeline(id: number): Promise<ThreatStoryTimeline> {
  return request<ThreatStoryTimeline>(`/threat-stories/${id}/timeline`);
}

export function fetchThreatStoryEntities(
  id: number,
): Promise<{ investigation_id: number; entities: ThreatStoryEntity[] }> {
  return request(`/threat-stories/${id}/entities`);
}

export function fetchThreatStoryEvidence(
  id: number,
): Promise<{ investigation_id: number; evidence: ThreatStoryEvidence[] }> {
  return request(`/threat-stories/${id}/evidence`);
}

export function fetchThreatStoryGraph(id: number): Promise<StoryGraph> {
  return request<StoryGraph>(`/threat-stories/${id}/graph`);
}

// ---------------------------------------------------------------------------
// Level 6: graph correlation (Neo4j-derived stories)
// ---------------------------------------------------------------------------

export function fetchGraphStories(limit = 50): Promise<GraphStoryListPage> {
  return request<GraphStoryListPage>(`/correlation/graph/stories${queryString({ limit })}`);
}

export function fetchGraphHealth(): Promise<GraphHealth> {
  return request<GraphHealth>("/correlation/graph/health");
}

export function fetchGraphDebugSample(): Promise<{ found: boolean; story?: GraphStory; message?: string }> {
  return request("/correlation/graph/debug/sample");
}

// ---------------------------------------------------------------------------
// Level 6: investigations v2 (Neo4j-derived)
// ---------------------------------------------------------------------------

export interface InvestigationEntity {
  indicator_type: string;
  indicator_value: string;
  risk: number;
  first_seen: string | null;
  last_seen: string | null;
  source_count: number;
  sources: string[];
  finding_count: number;
}

export interface InvestigationFinding {
  event_id: string;
  source_name: string;
  source_type: string;
  indicator_type: string;
  indicator_value: string;
  risk_score: number | null;
  severity: string;
  confidence: number | null;
  observed_at: string | null;
}

export interface InvestigationSource {
  name: string;
  type: string;
  event_count: number;
}

export interface InvestigationCve {
  cve_id: string;
  cvss: number | null;
  severity: string | null;
  description: string | null;
  published: string | null;
}

export interface InvestigationTechnique {
  technique_id: string;
  name: string | null;
  indicators: string[];
}

export interface InvestigationGraphNode {
  id: string;
  label: string;
  type: string;
  kind: string;
  risk?: number | null;
  severity?: string | null;
  cvss?: number | null;
  source?: string;
}

export interface InvestigationGraphEdge {
  from: string;
  to: string;
  relationship: string;
  confidence: string;
  source: string;
  evidence: string;
  weight?: number;
}

export interface InvestigationDetail {
  id: string;
  title: string;
  status: string;
  overall_risk: number;
  overall_confidence: number;
  first_seen: string | null;
  last_seen: string | null;
  event_count: number;
  indicator_count: number;
  source_count: number;
  cve_count: number;
  entities: InvestigationEntity[];
  findings: InvestigationFinding[];
  sources: InvestigationSource[];
  cves: InvestigationCve[];
  techniques: InvestigationTechnique[];
  graph: { nodes: InvestigationGraphNode[]; edges: InvestigationGraphEdge[] };
  correlation: { reasons: string[]; strength: number };
  data_source: string;
}

export interface InvestigationListPage {
  count: number;
  items: InvestigationDetail[];
  generated_at: string;
}

export function fetchInvestigationsV2(limit = 50): Promise<InvestigationListPage> {
  return request<InvestigationListPage>(`/investigations-v2${queryString({ limit })}`);
}

export function fetchInvestigationV2(id: string): Promise<InvestigationDetail> {
  return request<InvestigationDetail>(`/investigations-v2/${encodeURIComponent(id)}`);
}

export function reconcileThreatStories(
  hours?: number,
): Promise<{ events: number; findings: number; created: number; attached: number }> {
  return request(`/threat-stories/reconcile${queryString({ hours })}`, { method: "POST" });
}

export interface IocCorrelation {
  indicator: { type: string; value: string };
  observing_events: Array<{
    event_id: string;
    source_name: string | null;
    collected_at: string | null;
    severity: string | null;
    shared_indicators: string[];
    reasons: Array<{ code: string; label: string; evidence: string; contribution: number }>;
  }>;
  sources: string[];
  techniques: Array<{ technique_id: string; name?: string | null }>;
  vulnerabilities: string[];
  distinct_sources: number;
}

export function fetchIocCorrelation(type: string, value: string): Promise<IocCorrelation> {
  return request<IocCorrelation>(
    `/correlations/indicators/${encodeURIComponent(type)}/${encodeURIComponent(value)}`,
  );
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

export function formatTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString();
}

export function formatRelative(iso: string | null | undefined): string {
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
