from fastapi.testclient import TestClient

import app.api.findings as findings_api
from app.main import app

_ITEM = {
    "id": 1,
    "event_id": "evt-1",
    "source_name": "darknet_paste",
    "source_type": "darknet",
    "source_url": "http://x.onion/",
    "record_id": "p-1",
    "indicator_type": "cve",
    "indicator_value": "CVE-2024-1234",
    "defanged": False,
    "confidence": 0.98,
    "enrichment": {"cve_id": "CVE-2024-1234", "cvss": 9.8, "lookup": "ok"},
    "risk_score": 0.9,
    "severity": "high",
    "created_at": "2026-08-14T00:00:00+00:00",
}


def _fake_repo(monkeypatch):
    class Fake:
        def count(self, **kwargs):
            return 1

        def list(self, **kwargs):
            return [_ITEM]

        def summary(self):
            return {
                "total": 1,
                "by_severity": {"high": 1},
                "by_type": {"cve": 1},
                "top_cvss": [_ITEM],
            }

        def get(self, finding_id):
            return _ITEM if finding_id == 1 else None

    monkeypatch.setattr(findings_api, "_repository", lambda: Fake())


def test_list_findings(monkeypatch):
    _fake_repo(monkeypatch)
    response = TestClient(app).get("/findings")
    assert response.status_code == 200
    body = response.json()
    assert body["count"] == 1
    assert body["items"][0]["indicator_value"] == "CVE-2024-1234"


def test_list_findings_filters(monkeypatch):
    _fake_repo(monkeypatch)
    response = TestClient(app).get(
        "/findings", params={"severity": "high", "indicator_type": "cve"}
    )
    assert response.status_code == 200
    assert response.json()["count"] == 1


def test_findings_summary(monkeypatch):
    _fake_repo(monkeypatch)
    response = TestClient(app).get("/findings/summary")
    assert response.status_code == 200
    assert response.json()["total"] == 1


def test_get_finding_found(monkeypatch):
    _fake_repo(monkeypatch)
    response = TestClient(app).get("/findings/1")
    assert response.status_code == 200
    assert response.json()["event_id"] == "evt-1"


def test_get_finding_not_found(monkeypatch):
    _fake_repo(monkeypatch)
    response = TestClient(app).get("/findings/999")
    assert response.status_code == 404