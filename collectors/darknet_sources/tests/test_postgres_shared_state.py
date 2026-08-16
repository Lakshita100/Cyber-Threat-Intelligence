"""PostgreSQL registry: shared state and restart persistence.

These tests prove the two properties the SQLite registry could not provide:

1. **Restart persistence** — registry state survives a brand-new
   ``SourceRegistry`` instance (i.e. a process restart), because state lives
   in PostgreSQL rather than a container-local file or open connection.
2. **API/worker shared state** — a source written by a worker-style registry
   is immediately visible through the ``/sources`` FastAPI router built
   against the same database.

Both run against real PostgreSQL (see ``conftest.py``); they are skipped when
the test database is unreachable.
"""

from datetime import datetime, timezone

import app.api.sources as sources_api
from app.main import app
from fastapi.testclient import TestClient

from collectors.darknet_sources.config import DarknetSourcesSettings
from collectors.darknet_sources.models.registry import (
    SourceRecord,
    SourceStatus,
    SourceType,
)
from collectors.darknet_sources.registry.repository import SourceRegistry


def _make_source(source_id: str) -> SourceRecord:
    now = datetime.now(timezone.utc)
    return SourceRecord(
        source_id=source_id,
        source_type=SourceType.PASTE,
        current_url="http://example.onion/",
        normalized_url="http://example.onion/",
        onion_address="example.onion",
        parser_type="generic_paste",
        status=SourceStatus.ACTIVE,
        discovery_method="test",
        first_seen=now,
        created_at=now,
        updated_at=now,
    )


def test_restart_persistence(tmp_db: str) -> None:
    """A fresh registry instance still sees a source written by a previous one."""
    first = SourceRegistry(tmp_db)
    first.upsert_source(_make_source("persist-1"))

    # Simulate process restart: a brand-new registry against the same DB.
    second = SourceRegistry(tmp_db)
    loaded = second.get_source("persist-1")

    assert loaded is not None
    assert loaded.source_id == "persist-1"
    assert loaded.status == SourceStatus.ACTIVE
    assert len(second.list_sources()) == 1


def test_api_reads_worker_registry_state(tmp_db: str, monkeypatch) -> None:
    """The /sources API sees a source written by the worker's registry."""
    worker_registry = SourceRegistry(tmp_db)
    worker_registry.upsert_source(_make_source("shared-1"))

    def _settings():
        return DarknetSourcesSettings(postgres_url=tmp_db)

    monkeypatch.setattr(sources_api, "_settings", _settings)

    response = TestClient(app).get("/sources")
    assert response.status_code == 200
    items = response.json()
    assert any(item["source_id"] == "shared-1" for item in items)
    assert any(item["status"] == "ACTIVE" for item in items)


def test_api_summary_reflects_worker_writes(tmp_db: str, monkeypatch) -> None:
    worker_registry = SourceRegistry(tmp_db)
    worker_registry.upsert_source(_make_source("summary-1"))

    def _settings():
        return DarknetSourcesSettings(postgres_url=tmp_db)

    monkeypatch.setattr(sources_api, "_settings", _settings)

    response = TestClient(app).get("/sources/summary")
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 1
    assert body["by_status"]["ACTIVE"] == 1
