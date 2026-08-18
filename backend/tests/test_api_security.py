from fastapi.testclient import TestClient

import app.api.security as security
import app.api.sources as sources_api
from app.main import app


class FakeRegistry:
    def __init__(self) -> None:
        self.sources: dict[str, object] = {}

    def update_source_status(self, source_id: str, status) -> object | None:
        if source_id not in self.sources:
            return None
        return self.sources[source_id]

    def get_source(self, source_id: str) -> object | None:
        return self.sources.get(source_id)

    def list_sources(self, *args, **kwargs) -> list[object]:
        return list(self.sources.values())


def _client(monkeypatch) -> TestClient:
    monkeypatch.setattr(sources_api, "_registry", lambda: FakeRegistry())
    return TestClient(app)


def test_mutations_open_when_no_key_configured(monkeypatch):
    security.settings.api_key = ""
    client = _client(monkeypatch)
    # auth passes (disabled), then the source is not found -> 404 proves auth ran
    response = client.post("/sources/does-not-exist/activate")
    assert response.status_code == 404


def test_mutations_require_key_when_configured(monkeypatch):
    monkeypatch.setattr(security.settings, "api_key", "secret-key")
    client = _client(monkeypatch)

    assert client.post("/sources/x/activate").status_code == 401
    assert (
        client.post("/sources/x/activate", headers={"X-API-Key": "wrong"}).status_code
        == 401
    )
    # valid key passes auth; 404 proves the source lookup actually ran
    assert (
        client.post("/sources/x/activate", headers={"X-API-Key": "secret-key"}).status_code
        == 404
    )


def test_read_endpoints_stay_open_when_key_configured(monkeypatch):
    monkeypatch.setattr(security.settings, "api_key", "secret-key")
    client = _client(monkeypatch)
    response = client.get("/sources")
    assert response.status_code == 200
    assert response.json() == []


def test_admin_rate_limit_blocks_after_limit(monkeypatch):
    monkeypatch.setattr(security.settings, "api_admin_rate_limit_per_minute", 2)
    monkeypatch.setattr(security, "_limits", {})
    client = _client(monkeypatch)

    for _ in range(2):
        assert client.post("/sources/x/activate").status_code == 404
    assert client.post("/sources/x/activate").status_code == 429