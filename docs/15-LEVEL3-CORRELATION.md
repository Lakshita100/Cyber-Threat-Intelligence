# Level 3 Correlation Design

Explainable threat correlation over the semantic CTI graph (Neo4j) and
persisted findings (PostgreSQL). Complements the frozen data contract in
`docs/05-LEVEL3-CONTRACT.md`.

## 1. Design decision: on-demand computation

Correlation is **computed on demand** from the graph and findings tables.
There is no denormalized correlation table and no periodic precompute job.

Rationale:

- The graph is the authoritative store for *relationships*; PostgreSQL stores
  the *findings* the analyst cares about. Correlating on demand keeps a
  single source of truth for each concern.
- Bounded, indexed graph queries keep worst-case cost low (see §4).
- No stale-correlation window: results always reflect the current graph.

### PostgreSQL evaluation

The existing `findings` table already carries `enrichment` (JSONB, includes
`attack_mapping` and NVD data), `event_id`, `indicator_type`, `indicator_value`,
`source_name`, `risk_score`, `severity`. A dedicated correlation table was
**considered and rejected**:

- Sharing evidence lives naturally in the graph (`CONTAINS`, `MAPPED_TO`,
  `REPORTED_BY`); duplicating it in SQL would fork the source of truth.
- On-demand queries over `findings` with `event_id = ?` (indexed) for the
  related-finding merge are cheap and bounded.
- Adding `correlation_score` columns would bake in a score that changes as
  evidence accrues; the explained, recomputed score is always fresh.

If a future requirement needs offline/aggregate correlation, the natural
addition is a Postgres materialized projection fed from the graph, not a new
write path.

## 2. Scoring model

Each pair (target finding, related event) gets a score equal to the **sum of
named contributions**, capped at 1.0. Every contribution is backed by explicit
evidence in the response `reasons[]`.

| Code | Label | Weight | Evidence shown in `reasons[]` |
|---|---|---|---|
| `shared_indicator` | Shared indicator | 0.50 | The exact `indicator_type:value` observed in both events |
| `same_vulnerability` | Same vulnerability | 0.15 | Both events reference the same CVE (NVD-backed) |
| `shared_technique` | Shared ATT&CK technique | 0.15 | Both events map to the same `technique_id` |
| `temporal_proximity` | Temporal proximity | 0.15 | `collected_at` within the correlation window (default 24h) |
| `co_occurrence` | Indicator co-occurrence | 0.10 | Events share indicators beyond the exact IOC |
| `source_diversity` | Source diversity | 0.15 per extra source (max 2) | Distinct independent sources reporting the indicator |

The finding-level `correlation_score` is `min(1.0, best_pair_score +
source_diversity)`, so corroboration by multiple independent sources is
reflected exactly once.

### Worked example (matches acceptance criteria)

Target finding: SHA-256 indicator observed in one dark-web event.

- Another event contains the same SHA-256 → `shared_indicator` 0.50
- The indicator is reported by 3 independent sources → `source_diversity`
  0.15 × 2 = 0.30
- Both events collected within 2 hours → `temporal_proximity` 0.15
- Both events reference the same CVE → `same_vulnerability` 0.15
- **Correlation: 1.0** (0.50 + 0.15 + 0.15 + 0.30 = 1.10, capped)

`reasons[]` lists each contributor with its evidence string, so the score is
fully auditable.

## 3. Queries and endpoints

`GraphReader` (processing/correlation/reader.py) exposes only bounded,
parameterized queries; `CorrelationEngine` combines them into explainable
results; `CorrelationService` (backend) merges graph evidence with persisted
findings.

| Endpoint | Purpose |
|---|---|
| `GET /correlations/findings/{finding_id}` | Full explainable correlation for a finding |
| `GET /findings/{finding_id}/related` | Alias used by the analyst dashboard |
| `GET /correlations/indicators/{type}/{value}` | Events/sources/techniques observing an indicator |
| `GET /correlations/attack-patterns/{technique_id}` | Technique details + mapped indicators/events |
| `GET /correlations/sources/{source_name}/relationships` | Events reported by a source |
| `GET /correlations/graph/{entity_type}/{entity_id}/neighbors?depth=1..2` | Bounded graph neighborhood |

## 4. Boundedness

All graph queries are:

- **Parameterized** (Cypher injection-safe; no string-concatenated values).
- **Path-bounded**: fixed traversal length (2 hops for co-occurrence, 3 for
  neighbors at depth 2). No unrestricted `*` traversal.
- **Result-bounded**: explicit `LIMIT` on every query; engine-level cap on
  candidates (default 20, `DEFAULT_LIMIT`).
- **Ordered deterministically** for stable pagination/rendering.

## 5. Provenance of scores

- Scores are recomputed from live graph evidence; there is no persisted score.
- `reasons[].evidence` is concrete: indicator values, CVE ids, technique ids,
  source names, hour deltas. It is never a free-text guess.
- Confidence semantics follow the data contract (`docs/05-LEVEL3-CONTRACT.md`
  §5): per-evidence explanation, not a black-box number.

## 6. Known gaps

- No authentication on correlation endpoints (matches platform-wide known
  limitation; mutation/admin endpoints opt in separately).
- ATT&CK mappings are produced only for content mentions and the documented
  CVE table (`docs/16-LEVEL3-ATTACK.md`); threat-actor/campaign correlation
  is reserved until collectors can extract those entities.

## 7. Security review (Level 3 surface)

Reviewed 2026-08-18 against the new correlation surface:

- **Query injection**: every `GraphReader` query and every `FindingsRepository`
  statement is parameterized; path values (indicator value, event id, source
  name, technique id) are never concatenated. `entity_type` in
  `/correlations/graph/{entity_type}/...` is validated against a fixed
  allowlist and rejects anything else with 422.
- **Resource exhaustion / DoS**: all graph queries are path-bounded and
  `LIMIT`-ed (`DEFAULT_LIMIT = 20`); related-finding merge loops at most
  `limit` candidates × 50 findings each; source relationships capped at 500.
  No unbounded traversal is reachable from the API.
- **Secrets**: Neo4j credentials are supplied via env (`NEO4J_USERNAME`/
  `NEO4J_PASSWORD`), defaulted only for the local dev compose stack; nothing
  is logged, echoed, or committed beyond dev defaults.
- **Data integrity**: the correlation surface is read-only — it cannot mutate
  stored findings or graph nodes; writes remain owned by the persistence
  stage.
- **Fail closed**: an unreachable graph raises errors that surface as 5xx
  rather than returning fabricated correlations.