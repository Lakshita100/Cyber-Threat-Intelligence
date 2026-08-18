# Six-Person Team Structure

The project materials define six major workstreams. Adapt the names to the actual team members.

| Member | Workstream | Main responsibility |
|---|---|---|
| 1 | OSINT / Collectors | Source collection and normalization |
| 2 | Web/Security Engine | Safe checks and rules |
| 3 | Vulnerability / Threat Intel | CVE/advisory enrichment |
| 4 | AI/NLP | Entity extraction, classification, semantic intelligence |
| 5 | Backend / Scoring | FastAPI, DB, orchestration, scoring |
| 6 | Frontend / Reporting | Dashboard, graph, reports |

For the collector workstream, use six adapters:

```text
collectors/
  feodo/
  rss/
  otx/
  clearweb/
  darknet_paste/
  darknet_forum/
```

The repository owner/lead controls shared contracts and architecture.
