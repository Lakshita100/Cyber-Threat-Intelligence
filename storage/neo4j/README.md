# Neo4j

**Purpose:** the platform's semantic graph store for **relationships** between
intelligence entities. Runs as the `neo4j` docker compose service
(`neo4j:5-community`, HTTP 7474, Bolt 7687; dev auth `neo4j/change-me`).

## What lives here

The graph is written by `processing/persistence/graph.py` (`GraphWriter`) and
read by `processing/correlation/reader.py` (`GraphReader`) for the Level 3
correlation engine.

```text
ObservationEvent -CONTAINS->  Indicator
ObservationEvent -REPORTED_BY-> Source
Indicator(cve)   -MAPPED_TO->  Vulnerability   (NVD lookup ok)
Indicator        -MAPPED_TO->  AttackPattern   (evidence only)
```

## How it works

- **MERGE-based writes on stable keys** — node identity is derived from
  platform keys (event_id, `(type, value)`, `(name, type)`, normalized
  `CVE-...` / `T####.###` ids) so re-ingestion never duplicates nodes
  (see `docs/05-LEVEL3-CONTRACT.md`).
- **Evidence-only edges** — every relationship carries `reason` and `evidence`
  properties; no edge is written without backing evidence.
- **Bounded reads** — `GraphReader` exposes only parameterized, path-bounded,
  LIMIT-ed Cypher queries; correlation is computed on demand
  (see `docs/15-LEVEL3-CORRELATION.md`).
- **Constraints/indexes** created idempotently on schema init.

## Config

`NEO4J_URI` (default `bolt://neo4j:7687`), `NEO4J_USERNAME`/`NEO4J_PASSWORD`
(defaulted only for the local dev compose stack). See also
`PERSISTENCE_NEO4J_URI`/`_USERNAME`/`_PASSWORD` in `.env.example`.

## Verify

```bash
curl -u neo4j:change-me http://localhost:7474/   # Neo4j Browser
```