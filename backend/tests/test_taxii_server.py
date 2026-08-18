"""Tests for the TAXII 2.1 server endpoints."""

from fastapi.testclient import TestClient

from app.main import app
from app.sharing import taxii_server
from app.sharing.config import settings as default_settings


def _make_client(monkeypatch, api_key: str = "") -> TestClient:
    monkeypatch.setattr(default_settings, "api_key", api_key)
    return TestClient(app)


def test_discovery():
    client = TestClient(app)
    response = client.get("/taxii/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/taxii+json")
    body = response.json()
    assert body["title"] == default_settings.identity_name
    assert "taxii-2.1" in body["versions"]
    assert default_settings.api_root_path.rstrip("/") in body["api_roots"]


def test_discovery_requires_auth_when_configured(monkeypatch):
    monkeypatch.setattr(default_settings, "api_key", "secret")
    client = TestClient(app)
    assert client.get("/taxii/").status_code == 401
    ok = client.get("/taxii/", headers={"Authorization": "Bearer secret"})
    assert ok.status_code == 200
    bad = client.get("/taxii/", headers={"Authorization": "Bearer wrong"})
    assert bad.status_code == 401


def test_api_root_info():
    client = TestClient(app)
    api_root = default_settings.api_root_path.strip("/")
    response = client.get(f"/taxii/{api_root}/")
    assert response.status_code == 200
    body = response.json()
    assert "taxii-2.1" in body["versions"]
    assert body["title"] == default_settings.api_root_title


def test_api_root_unknown_returns_404():
    client = TestClient(app)
    assert client.get("/taxii/not-a-root/").status_code == 404


def test_list_collections():
    client = TestClient(app)
    api_root = default_settings.api_root_path.strip("/")
    response = client.get(f"/taxii/{api_root}/collections/")
    assert response.status_code == 200
    collections = response.json()["collections"]
    assert len(collections) == 1
    collection = collections[0]
    assert collection["id"] == default_settings.collection_id
    assert collection["can_read"] is True
    assert collection["can_write"] is False


def test_get_collection():
    client = TestClient(app)
    api_root = default_settings.api_root_path.strip("/")
    response = client.get(
        f"/taxii/{api_root}/collections/{default_settings.collection_id}/"
    )
    assert response.status_code == 200
    assert response.json()["id"] == default_settings.collection_id


def test_get_collection_unknown_returns_404():
    client = TestClient(app)
    api_root = default_settings.api_root_path.strip("/")
    assert client.get(f"/taxii/{api_root}/collections/nope/").status_code == 404


def test_get_objects_calls_exporter(monkeypatch):
    client = TestClient(app)
    api_root = default_settings.api_root_path.strip("/")

    captured = {}

    class FakeExporter:
        def export_bundle(self, **kwargs):
            captured.update(kwargs)
            return _stub_bundle()

    monkeypatch.setattr(taxii_server, "_exporter", lambda repo: FakeExporter())

    response = client.get(
        f"/taxii/{api_root}/collections/{default_settings.collection_id}/objects/"
    )
    assert response.status_code == 200
    assert captured["limit"] == 100
    assert captured["offset"] == 0
    assert captured["dedupe"] is True
    assert captured["severity"] is None
    body = response.json()
    assert len(body["objects"]) == 1
    assert body["objects"][0]["type"] == "indicator"
    assert body["more"] is None


def test_get_objects_applies_filters(monkeypatch):
    client = TestClient(app)
    api_root = default_settings.api_root_path.strip("/")

    captured = {}

    class FakeExporter:
        def export_bundle(self, **kwargs):
            captured.update(kwargs)
            return _stub_bundle()

    monkeypatch.setattr(taxii_server, "_exporter", lambda repo: FakeExporter())

    response = client.get(
        f"/taxii/{api_root}/collections/{default_settings.collection_id}/objects/",
        params={
            "severity": "high",
            "indicator_type": "ipv4",
            "source_name": "otx",
            "event_id": "evt-1",
            "limit": 25,
        },
    )
    assert response.status_code == 200
    assert captured["severity"] == "high"
    assert captured["indicator_type"] == "ipv4"
    assert captured["source_name"] == "otx"
    assert captured["event_id"] == "evt-1"
    assert captured["limit"] == 25


def test_get_objects_pagination_cursor(monkeypatch):
    client = TestClient(app)
    api_root = default_settings.api_root_path.strip("/")

    captured = {}

    class FakeExporter:
        def export_bundle(self, **kwargs):
            captured.update(kwargs)
            return _stub_bundle(10)

    monkeypatch.setattr(taxii_server, "_exporter", lambda repo: FakeExporter())

    response = client.get(
        f"/taxii/{api_root}/collections/{default_settings.collection_id}/objects/",
        params={"limit": 10},
    )
    assert response.status_code == 200
    assert response.json()["more"] is not None

    next_response = client.get(
        f"/taxii/{api_root}/collections/{default_settings.collection_id}/objects/",
        params={"limit": 10, "cursor": response.json()["more"]},
    )
    assert next_response.status_code == 200
    assert captured["offset"] == 10


def test_get_objects_invalid_cursor(monkeypatch):
    client = TestClient(app)
    api_root = default_settings.api_root_path.strip("/")
    response = client.get(
        f"/taxii/{api_root}/collections/{default_settings.collection_id}/objects/",
        params={"cursor": "not-a-cursor"},
    )
    assert response.status_code == 400


def test_get_objects_unknown_collection(monkeypatch):
    client = TestClient(app)
    api_root = default_settings.api_root_path.strip("/")
    response = client.get(
        f"/taxii/{api_root}/collections/nope/objects/",
    )
    assert response.status_code == 404


def test_get_manifest(monkeypatch):
    client = TestClient(app)
    api_root = default_settings.api_root_path.strip("/")

    class FakeExporter:
        def export_bundle(self, **kwargs):
            return _stub_bundle(2)

    monkeypatch.setattr(taxii_server, "_exporter", lambda repo: FakeExporter())

    response = client.get(
        f"/taxii/{api_root}/collections/{default_settings.collection_id}/manifest/"
    )
    assert response.status_code == 200
    body = response.json()
    assert len(body["objects"]) == 2
    item = body["objects"][0]
    assert item["id"].startswith("indicator--")
    assert item["media_type"].startswith("application/stix+json")


def _stub_bundle(count: int = 1):
    import uuid

    import stix2

    objects = []
    for i in range(count):
        objects.append(
            stix2.Indicator(
                id=f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'ind-{i}')}",
                name=f"ind-{i}",
                pattern="[ipv4-addr:value = '1.2.3.4']",
                pattern_type="stix",
                valid_from="2026-01-01T00:00:00Z",
            )
        )
    bundle = stix2.Bundle(objects=objects)
    return bundle


def test_settings_defaults():
    assert default_settings.collection_id == "osint-cti-intelligence"
    assert default_settings.api_key == ""
    assert default_settings.enabled is True