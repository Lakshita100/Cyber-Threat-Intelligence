# STIX 2.1 / TAXII 2.1 Sharing

The platform exposes its persisted intelligence as STIX 2.1 and serves it
through a read-only TAXII 2.1 server. This document covers configuration,
the object mapping, the endpoints, and verification.

## Scope and contract

The export honors the frozen Level 3 contract (`docs/05-LEVEL3-CONTRACT.md`):
only entities the platform can populate with evidence are emitted. The
reserved entities (`ThreatActor`, `Malware`, `Campaign`, `Tool`) are **never
fabricated**.

| Platform entity | STIX 2.1 object | Notes |
| --- | --- | --- |
| CVE finding | `vulnerability` | NVD-backed, `external_references` |
| Indicator (ipv4/ipv6/domain/onion/email/url/hash) | `indicator` + SCO | SCO is the machine-readable observable |
| Reporting source | `identity` | deterministic per `(source_name, source_type)` |
| Event | `observed-data` + `report` | `observed-data.object_refs` references SCOs only |

All object ids are deterministic (uuid5 over the platform key), so repeat
exports are idempotent. Indicator patterns always use the machine-readable
value (defanged text is reversed via `app/sharing/defang.py`); a defanged
value that cannot be converted raises `DefangError` instead of leaking into
a pattern.

## Configuration (prefix `TAXII_`)

| Variable | Default | Purpose |
| --- | --- | --- |
| `TAXII_ENABLED` | `true` | Master switch |
| `TAXII_IDENTITY_NAME` / `TAXII_IDENTITY_DESCRIPTION` | OSINT CTI Platform | Identity + discovery title/description |
| `TAXII_API_ROOT_PATH` | `/osint-cti/` | API root path (must differ from discovery `/taxii/`) |
| `TAXII_API_ROOT_TITLE` / `TAXII_API_ROOT_DESCRIPTION` | ... | API root metadata |
| `TAXII_COLLECTION_ID` | `osint-cti-intelligence` | Single collection id |
| `TAXII_MAX_CONTENT_LENGTH` | `10000000` | Max response content length advertised |
| `TAXII_DEFAULT_PAGE_SIZE` | `100` | Default object page size |
| `TAXII_API_KEY` | *(empty)* | Optional shared Bearer key; empty = no auth (known platform limitation) |

## Endpoints

- `GET /taxii/` — TAXII 2.1 discovery
- `GET /osint-cti/` — API root info
- `GET /osint-cti/collections/` and `GET /osint-cti/collections/{id}/`
- `GET /osint-cti/collections/{id}/objects/` — STIX objects with TAXII
  filters (`match[severity]`, `match[indicator_type]`, `match[source_name]`,
  `match[event_id]`, `added_after`) and `limit`/`next` object pagination
- `GET /osint-cti/collections/{id}/manifest/` — object manifest

Pagination follows TAXII 2.1: the server returns a `more` token that is
passed back as the `next` query parameter.

## Usage

Serve the API as usual (uvicorn). Example with the `taxii2-client` SDK:

```python
from taxii2client import v21

server = v21.Server("http://localhost:8000/taxii/")
collection = server.api_roots[0].collections[0]
env = collection.get_objects(limit=50)
for obj in env["objects"]:
    print(obj["type"], obj["id"])
```

## Tests

- `backend/tests/test_defang.py` — defang -> machine-readable conversion.
- `backend/tests/test_stix_mapping.py` — object mapping + bundle structure,
  dedupe, STIX 2.1 round-trip (`stix2.parse`, `allow_custom=True`).
- `backend/tests/test_taxii_server.py` — endpoint unit tests (TestClient).
- `backend/tests/test_taxii_integration.py` — `taxii2-client` SDK against a
  live uvicorn server on an ephemeral port with a stubbed findings
  repository (no PostgreSQL required).

## Known limitations

- Read-only TAXII (collections are `can_write: false`).
- Authentication is an optional shared Bearer key, disabled by default.
- The full sharing E2E on the live stack (collector -> processing ->
  PostgreSQL -> Neo4j -> Level 3 -> STIX -> TAXII -> external client) is
  pending the live docker stack; the pipeline stages are covered by unit and
  integration tests.
