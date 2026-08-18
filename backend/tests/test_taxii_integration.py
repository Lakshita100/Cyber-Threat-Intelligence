"""taxii2-client integration tests against a live uvicorn server.

The server is started in a background thread on an ephemeral port with a
stubbed findings repository (no live PostgreSQL required). The external
``taxii2client`` SDK drives the discovery -> api root -> collection ->
objects/manifest flow end to end.
"""

import threading
import time
from datetime import UTC, datetime

import pytest
import uvicorn
from taxii2client import v21 as t21

from app.sharing import taxii_server
from app.sharing.config import SharingSettings
from app.sharing.config import settings as default_settings

FINDINGS = [
    {
        "id": 1,
        "event_id": "evt-int-1",
        "source_name": "otx",
        "source_type": "clearweb",
        "source_url": "https://otx.example/",
        "record_id": "r-1",
        "indicator_type": "ipv4",
        "indicator_value": "185[.]130[.]5[.]66",
        "defanged": True,
        "confidence": 0.95,
        "enrichment": {},
        "risk_score": 0.7,
        "severity": "high",
        "created_at": datetime(2026, 8, 1, tzinfo=UTC),
    },
    {
        "id": 2,
        "event_id": "evt-int-1",
        "source_name": "otx",
        "source_type": "clearweb",
        "source_url": "https://otx.example/",
        "record_id": "r-1",
        "indicator_type": "cve",
        "indicator_value": "CVE-2024-3094",
        "defanged": True,
        "confidence": 0.98,
        "enrichment": {"description": "xz utils backdoor", "references": []},
        "risk_score": 0.95,
        "severity": "critical",
        "created_at": datetime(2026, 8, 1, tzinfo=UTC),
    },
    {
        "id": 3,
        "event_id": "evt-int-2",
        "source_name": "feodo",
        "source_type": "feodo",
        "source_url": "https://feodo.example/",
        "record_id": "r-2",
        "indicator_type": "domain",
        "indicator_value": "c2[.]example[.]com",
        "defanged": True,
        "confidence": 0.9,
        "enrichment": {},
        "risk_score": 0.5,
        "severity": "medium",
        "created_at": datetime(2026, 8, 2, tzinfo=UTC),
    },
]


class StubRepository:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def list(self, **kwargs) -> list[dict]:
        self.calls.append(kwargs)
        rows = list(FINDINGS)
        for key in ("severity", "indicator_type", "source_name", "event_id"):
            value = kwargs.get(key)
            if value:
                rows = [r for r in rows if r[key] == value]
        offset = kwargs.get("offset", 0)
        limit = kwargs.get("limit", 50)
        return rows[offset : offset + limit]


class _Server:
    def __init__(self) -> None:
        self.port = 0
        self._thread: threading.Thread | None = None
        self._server: uvicorn.Server | None = None

    def start(self, settings_override: SharingSettings) -> None:
        config = uvicorn.Config(
            "app.main:app",
            host="127.0.0.1",
            port=self.port,
            log_level="error",
        )
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(
            target=self._server.run, daemon=True
        )
        self._thread.start()
        for _ in range(100):
            try:
                import socket

                with socket.create_connection(("127.0.0.1", self.port), timeout=0.1):
                    return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("server did not start")

    def stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=5)


@pytest.fixture()
def server(monkeypatch):
    import socket

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    monkeypatch.setattr(default_settings, "api_key", "")
    repo = StubRepository()

    def fake_repository():
        return repo

    monkeypatch.setattr(taxii_server, "_repository", fake_repository)
    from app.main import app as _app  # noqa: F401

    srv = _Server()
    srv.port = port
    srv.start(default_settings)
    try:
        yield f"http://127.0.0.1:{port}/taxii/", repo
    finally:
        srv.stop()


def test_sdk_discovers_and_lists_collections(server):
    url, _ = server
    taxii = t21.Server(url)
    assert taxii.title == default_settings.identity_name
    assert "taxii-2.1" in taxii.custom_properties["versions"]

    api_root = taxii.api_roots[0]
    assert api_root.title == default_settings.api_root_title

    collections = list(api_root.collections)
    assert len(collections) == 1
    assert collections[0].id == default_settings.collection_id
    assert collections[0].can_read is True
    assert collections[0].can_write is False


def test_sdk_get_objects_returns_stix_bundle(server):
    url, repo = server
    taxii = t21.Server(url)
    collection = taxii.api_roots[0].collections[0]

    env = collection.get_objects()
    assert "objects" in env
    objects = env["objects"]
    types = {o["type"] for o in objects}
    assert {"indicator", "vulnerability", "ipv4-addr", "domain-name",
            "observed-data", "report", "identity"} <= types
    # Defanged values never leak into STIX patterns.
    for obj in objects:
        if obj["type"] == "indicator":
            assert "[.]" not in obj["pattern"]
    assert repo.calls, "repository must be consulted"


def test_sdk_manifest_lists_objects(server):
    url, _ = server
    taxii = t21.Server(url)
    collection = taxii.api_roots[0].collections[0]

    manifest = collection.get_manifest()
    assert "objects" in manifest
    ids = {item["id"] for item in manifest["objects"]}
    assert ids, "manifest must list objects"
    assert all(item["media_type"].startswith("application/stix+json")
               for item in manifest["objects"])


def test_sdk_objects_with_filter(server):
    url, repo = server
    taxii = t21.Server(url)
    collection = taxii.api_roots[0].collections[0]

    env = collection.get_objects(indicator_type="ipv4")
    objects = env["objects"]
    assert objects
    # Only ipv4 findings are exported: no domain or vulnerability objects.
    types = {o["type"] for o in objects}
    assert "domain-name" not in types
    assert "vulnerability" not in types
    assert "ipv4-addr" in types
    assert repo.calls[-1]["indicator_type"] == "ipv4"


def test_sdk_pagination_cursor(server):
    url, repo = server
    taxii = t21.Server(url)
    collection = taxii.api_roots[0].collections[0]

    first = collection.get_objects(limit=2)
    assert len(first["objects"]) == 2
    assert first["more"] is not None

    second = collection.get_objects(limit=2, next=first["more"])
    assert len(second["objects"]) >= 1
    # Pages must not overlap: object ids on page 2 differ from page 1.
    first_ids = {o["id"] for o in first["objects"]}
    second_ids = {o["id"] for o in second["objects"]}
    assert not (first_ids & second_ids)
    assert repo.calls, "repository must be consulted"


def test_sdk_rejects_bad_credentials(server, monkeypatch):
    monkeypatch.setattr(default_settings, "api_key", "sekrit")
    url, _ = server
    taxii = t21.Server(url, user="u", password="wrong")
    with pytest.raises(Exception) as excinfo:
        _ = taxii.api_roots
    assert excinfo.value is not None


def test_bundle_objects_are_valid_stix(server):
    url, _ = server
    taxii = t21.Server(url)
    collection = taxii.api_roots[0].collections[0]
    env = collection.get_objects()
    import stix2

    parsed = stix2.parse(
        stix2.Bundle(objects=env["objects"], allow_custom=True).serialize(),
        allow_custom=True,
    )
    assert len(parsed.objects) == len(env["objects"])