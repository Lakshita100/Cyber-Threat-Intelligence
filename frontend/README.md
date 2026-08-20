# Frontend

React-based analyst dashboard for the OSINT CTI platform, built with
React 18 + TypeScript (strict) + Vite + Tailwind. It is the **Level 5
presentation** layer: it queries the FastAPI backend (`/api`) and visualizes
the persisted intelligence (findings, correlations, IOC search, threat map,
knowledge base, alerts, cases, reports).

## Purpose

Give an analyst a single dark-themed surface to: monitor live ingestion and
risk posture, search and investigate indicators, explore the correlation graph
and threat map, track alerts and cases, generate reports, and browse the
platform's knowledge base and research references.

## Pages (hash routes)

| Route | Page | Purpose |
|---|---|---|
| `/dashboard` | DashboardPage | 3×3 analyst grid: KPI summary cards, trends, distribution, recent threats, live threat map, AI insights panel, top IOCs, knowledge shortcuts. |
| `/findings` | FindingsPage | Filterable table of persisted findings (severity, indicator type, source, CVSS, risk score). |
| `/threat-feed` | ThreatFeedPage | Chronological threat feed grouped by event. |
| `/ioc-search` | IocSearchPage | Defang-aware IOC search with type filtering, stats and autocomplete suggestions. |
| `/ioc/:type/:value` | IocDetailPage | IOC detail: occurrences, sources, risk, related CVEs/techniques. |
| `/graph` `/graph/:type/:id` | GraphPage | Interactive correlation graph over Neo4j neighbors. |
| `/threat-map` | ThreatMapPage | Live Leaflet map of source IPs (GeoIP markers, clusterable). |
| `/ai-insights` | AiInsightsPage | Deterministic, evidence-based insights (no LLM backend). |
| `/reports` | ReportsPage | Generate, list, view and CSV-export reports. |
| `/knowledge` `/knowledge/:id` | KnowledgePage | Knowledge base catalog, search and article content. |
| `/research` | ResearchPage | Research references catalog. |
| `/alerts` | AlertsPage | Alert center derived from critical/high findings; acknowledge/resolve. |
| `/cases` | CasesPage | Case management (create/update/attach items). |
| `/investigations` | InvestigationsPage | Saved investigations. |
| `/settings` | SettingsPage | Collector status snapshot (enabled/disabled, schedules). |

## How it works

- **API client:** `src/api.ts` is a typed client (~600 lines) covering every
  backend endpoint. Components never issue raw `fetch` calls directly.
- **Routing:** `src/App.tsx` uses a hash router (`createHashRouter`) so the SPA
  works behind nginx without server-side rewrite rules.
- **Shell:** `src/components/AppShell.tsx` renders the sidebar + top bar
  (global search with debounce, unresolved-alert badge, live status) around an
  `<Outlet/>`.
- **IOC helpers:** `src/lib/ioc.ts` mirrors the backend rules (IOC type
  labels, defang↔machine conversion, type detection) so the UI and API agree.
- **Charts/maps:** recharts (trends/distributions), Leaflet +
  react-leaflet + react-leaflet-cluster (threat map).

## Stack

- React 18 + TypeScript (strict)
- Vite 6 dev server with `/api` proxy to the backend
- react-router-dom 7 (hash router), recharts 3, leaflet 1.9
- Vitest + React Testing Library + jsdom for tests
- nginx production image (`infrastructure/frontend/Dockerfile`) that serves the
  static build and reverse-proxies `/api/*` to the `api` service

## Run

```text
# dev (http://localhost:5173, /api proxied to localhost:8000)
npm install
npm run dev

# production (docker compose)
docker compose up --build frontend   # http://localhost:3000
```

## Build

```text
npm run build   # emits dist/
```

## Test

```text
npm test        # Vitest + React Testing Library
```

## API proxy

In development, `vite.config.ts` rewrites `/api/*` to `http://localhost:8000/*`
(override with `VITE_API_TARGET`). In Docker, nginx performs the same rewrite
to the `api` service.