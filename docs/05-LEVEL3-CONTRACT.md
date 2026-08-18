# Level 3 Data Contract

Canonical model for storage and correlation (PostgreSQL + Neo4j).

This document **freezes** the Level 3 data contract. It is the source of
truth for graph entities, relationships, provenance, and correlation.

> Scope rule: only entities and relationships that can be populated with
> actual platform evidence are implemented. Entities that are not yet
> reliably extractable are **reserved** (documented here, never fabricated).

---

## 1. Identifier strategy

Every graph node must have a stable, globally unique identity so `MERGE`
writes are idempotent and re-ingestion never duplicates a node.

| Entity | Node label | Stable key |
|---|---|---|
| Observation event | `ObservationEvent` | `event_id` |
| Indicator | `Indicator` | `(type, value)` |
| Source | `Source` | `(name, type)` |
| Vulnerability (CVE) | `Vulnerability` | `cve_id` (normalized uppercase) |
| Attack pattern (ATT&CK) | `AttackPattern` | `technique_id` (e.g. `T1059.001`) |

- Indicator values are stored **as collected** (defanged) and are unique per
  type. A defanged `45[.]84[.]107[.]174` and a defanged `45[.]84[.]107[.]175`
  are two distinct indicators, exactly as they were observed.
- CVE ids are normalized to uppercase (`cve-2024-3094` -> `CVE-2024-3094`)
  before node creation.
- ATT&CK technique ids are normalized to uppercase `T####(.###)?` form.

## 2. Node property vocabulary

Shared properties (all nodes):

| Property | Type | Semantics |
|---|---|---|
| `first_seen_at` | datetime (UTC) | First time this node was ingested (immutable; set only when absent). |
| `last_seen_at` | datetime (UTC) | Most recent observation (always updated). |
| `source_name` | str | Source that reported the node (`event.source.name`). |
| `source_type` | str | Source category (`darknet` / `clearweb` / `feodo` / `otx` / `rss`). |
| `source_url` | str | URL/feed of the reporting source, when known. |
| `confidence` | float [0,1] | Evidence confidence attached to the node (see §5). |
| `provenance` | str | Human-readable evidence pointer (event id / record id / content hash). |

Entity-specific properties:

| Node | Extra properties |
|---|---|
| `ObservationEvent` | `schema_version`, `content_hash`, `collected_at`, `risk_score`, `severity`, `record_id` |
| `Indicator` | `value` is the property; `type` is encoded in the stable key |
| `Source` | `name`, `type`, `url` |
| `Vulnerability` | `description`, `cvss` (numeric base score), `severity`, `published_at`, `references` (list), `lookup` (`ok` / `not_found` / `error`) |
| `AttackPattern` | `name`, `tactics` (list), `dataset_version` (e.g. `v16.1`) |

## 3. Relationship vocabulary

Only evidence-backed relationships are written.

| Relationship | From | To | Meaning / evidence requirement |
|---|---|---|---|
| `CONTAINS` | `ObservationEvent` | `Indicator` | The event's record/extraction produced this indicator. |
| `REPORTED_BY` | `ObservationEvent` | `Source` | The event was collected from this source (`event.source`). |
| `MAPPED_TO` | `Indicator (type=cve)` | `Vulnerability` | NVD lookup `ok`; the CVE indicator maps to the canonical vulnerability entity. |
| `MAPPED_TO` | `Indicator` | `AttackPattern` | ATT&CK mapping evidence exists for this indicator (technique id mentioned in content, or a documented CVE-to-technique mapping). Never written without evidence. |

Reserved for future evidence (documented, not implemented):

`INDICATES`, `USES`, `TARGETS`, `EXPLOITS`, `RELATED_TO`, `SIGHTED_IN` —
reserved for ThreatActor / Malware / Campaign entities, which are not yet
reliably extractable from current collector output.

Every relationship carries:

| Property | Semantics |
|---|---|
| `reason` | Short label describing why the edge exists (e.g. `shared_event_content`, `nvd_ok`, `attack_mapping_evidence`). |
| `evidence` | Concrete pointer (event id, NVD reference, technique id). |
| `first_seen_at` | Immutable first-write timestamp. |
| `last_seen_at` | Updated on re-observation. |

## 4. Provenance model

- **Node-level provenance**: `source_name`, `source_type`, `source_url`,
  `provenance`, `first_seen_at`, `last_seen_at`.
- **Relationship-level provenance**: `reason`, `evidence`, timestamps.
- Provenance is derived from the `ObservationEvent.source` and
  `event.record` payloads — never invented.
- Re-ingesting the same event (at-least-once redelivery) updates
  `last_seen_at` only; `first_seen_at`, keys, and structure never change.

## 5. Confidence semantics

- `Indicator.confidence` is the extraction/collector confidence, already
  carried on the shared `Indicator` model.
- `ObservationEvent` confidence is the event-level reliability from the
  enrichment `source_reliability` stage.
- Correlation confidence is explained per-evidence (`reasons`), never a
  black-box number (see `docs/06-LEVEL3-CORRELATION.md`).

## 6. Timestamps

- `collected_at` / `observed_at`: when the source was observed (UTC).
- `first_seen_at` / `last_seen_at`: ingestion bookkeeping (UTC).
- `created_at` (PostgreSQL findings): row creation (UTC).

All timestamps are timezone-aware UTC.

## 7. Evidence requirements (non-negotiable)

1. A relationship exists only if the underlying evidence exists.
2. An ATT&CK technique is mapped only when:
   - the collected content references a technique id (`T####`), or
   - a documented, versioned mapping entry matches the finding's CVE.
3. No intelligence is fabricated to populate a field.
4. Correlation reasons must reference the exact evidence (shared indicator
   value, source names, timestamps, CVE ids, technique ids).

## 8. Entities reserved (not yet extractable)

`ThreatActor`, `Malware`, `Campaign`, `Tool` — reserved. Collector output
does not yet reliably produce these entities; the graph model and queries
are designed so they can be added without breaking existing writes.

---

## Change control

Any change to this contract (node labels, key strategy, relationship
vocabulary) must be documented here first, then implemented with a
migration/backfill for existing graph data.