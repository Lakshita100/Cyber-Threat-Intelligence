# MinIO / S3

**Status:** placeholder / optional object storage — **not implemented**.

## Purpose (planned)

Raw snapshot/object storage for collected artifacts (original HTML pages,
paste dumps, downloaded files) that need to be retained for evidence without
bloating the relational store. Would be used by collectors and/or the
persistence stage to archive raw content alongside the sanitized, extracted
intelligence.

## Current reality

Raw content is **not retained** today. Sanitized content is stored in
PostgreSQL (findings + level5 tables); collectors persist raw material only
transiently before parsing. Retaining raw snapshots would require an isolated
storage boundary (as the darknet paste security architecture recommends when
raw snapshots are kept) — see `docs/06-DARKNET-PASTE-SETUP.md`.

No code changes to collectors or the API are required to add this later;
introducing it is an additive feature, not a refactor.