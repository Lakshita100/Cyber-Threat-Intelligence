# Elasticsearch

**Status:** placeholder / optional search-indexing layer — **not implemented**.

## Purpose (planned)

A dedicated search/index layer to complement PostgreSQL for large-scale,
full-text IOC and document search when the findings volume outgrows direct SQL
queries.

## Current reality

There is no Elasticsearch service, client, or write path in the codebase.
Search today is served by:

- **PostgreSQL-backed IOC search** (`backend/app/services/iocs.py`), with
  defang-aware matching, stats and suggestions.
- **Global search** (`backend/app/services/search.py`) across findings,
  knowledge base and research references.

If an indexing layer is added later, the natural seam is the persistence stage
(`processing/persistence/`) writing a denormalized index in parallel with
PostgreSQL/Neo4j. No changes are needed to collectors or the API contract to
introduce it.