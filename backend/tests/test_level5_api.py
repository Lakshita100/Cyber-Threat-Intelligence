from fastapi.testclient import TestClient

import app.api.ai as ai_api
import app.api.alerts as alerts_api
import app.api.cases as cases_api
import app.api.dashboard as dashboard_api
import app.api.iocs as iocs_api
import app.api.notes as notes_api
import app.api.reports as reports_api
import app.api.search as search_api
import app.api.threats as threats_api
from app.api import geo as geo_api
from app.main import app

_FINDING = {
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


def _fake_analytics():
    class Fake:
        def summary(self):
            return {
                "total_findings": 1,
                "critical_threats": 1,
                "active_iocs": 1,
                "malicious_ips": 0,
                "suspicious_urls": 0,
                "threat_reports": 1,
                "ai_risk_score": 90,
                "last_updated": "2026-08-14T00:00:00+00:00",
            }

        def trends(self, hours=24):
            return [
                {
                    "time": "2026-08-14T00:00:00+00:00",
                    "count": 1,
                    "critical": 1,
                    "high": 0,
                    "medium": 0,
                    "low": 0,
                }
            ]

        def distribution(self):
            return {"total": 1, "by_type": [{"key": "cve", "count": 1}], "by_severity": [{"key": "high", "count": 1}]}

        def recent(self, limit=10):
            return [_FINDING]

        def top_iocs(self, limit=10, indicator_type=None, hours=24):
            return {
                "items": [
                    {
                        "indicator_type": "cve",
                        "indicator_value": "CVE-2024-1234",
                        "occurrences": 1,
                        "max_risk": 90,
                        "severity": "high",
                        "last_seen": "2026-08-14T00:00:00+00:00",
                        "source_name": "darknet_paste",
                        "sources": ["darknet_paste"],
                    }
                ],
                "total": 1,
                "limit": limit,
                "window": f"{hours}h" if hours else "all",
            }

    return Fake()


def _fake_search():
    class Fake:
        def search(self, query, *, indicator_type=None, limit=20, offset=0):
            return {
                "count": 1,
                "items": [
                    {
                        "id": 1,
                        "indicator_type": "cve",
                        "indicator_value": "CVE-2024-1234",
                        "source_name": "darknet_paste",
                        "severity": "high",
                        "risk_score": 0.9,
                    }
                ],
            }

        def detail(self, indicator_type, indicator_value):
            return {
                "indicator": {"type": indicator_type, "value": indicator_value},
                "found": True,
                "findings": [_FINDING],
                "first_seen": "2026-08-14T00:00:00+00:00",
                "last_seen": "2026-08-14T00:00:00+00:00",
                "sources": ["darknet_paste"],
                "distinct_sources": 1,
                "max_risk": 90,
                "max_risk_severity": "high",
                "best_confidence": 98,
                "related_types": ["cve"],
                "finding_count": 1,
            }

    return Fake()


def _fake_threat_feed():
    class Fake:
        def list(self, **kwargs):
            return {
                "count": 1,
                "items": [
                    {
                        "event_id": "evt-1",
                        "source_name": "darknet_paste",
                        "source_type": "darknet",
                        "title": "CVE-2024-1234",
                        "severity": "high",
                        "created_at": "2026-08-14T00:00:00+00:00",
                        "indicator_count": 1,
                    }
                ],
            }

        def get(self, event_id, source_name):
            if event_id != "evt-1":
                return None
            return {
                "event_id": event_id,
                "source_name": source_name,
                "title": "CVE-2024-1234",
                "severity": "high",
                "indicator_count": 1,
                "indicators": [_FINDING],
            }

    return Fake()


def _fake_alerts(monkeypatch):
    store = _fake_alerts_store()
    findings = _fake_findings()
    monkeypatch.setattr(alerts_api, "_store", lambda: store)
    monkeypatch.setattr(alerts_api, "_findings", lambda: findings)


def _fake_alerts_store():
    class Fake:
        def init_schema(self):
            pass

        def sync_alerts_from_findings(self, findings):
            return 1

        def list_alerts(self, severity=None, status=None, limit=50, offset=0):
            return {"count": 1, "items": [_ALERT]}

        def update_alert_status(self, alert_id, status):
            return _ALERT if alert_id == 1 else None

        def unresolved_count(self):
            return 1

    return Fake()


def _fake_findings():
    class Fake:
        def list(self, **kwargs):
            return [_FINDING]

    return Fake()


_ALERT = {
    "id": 1,
    "finding_id": 1,
    "title": "cve:CVE-2024-1234",
    "indicator_type": "cve",
    "indicator_value": "CVE-2024-1234",
    "severity": "high",
    "reason": "high severity",
    "source_name": "darknet_paste",
    "status": "NEW",
    "created_at": "2026-08-14T00:00:00+00:00",
    "resolved_at": None,
}


# --------------------------------------------------------------------------- #
# Dashboard
# --------------------------------------------------------------------------- #


def test_dashboard_summary(monkeypatch):
    monkeypatch.setattr(dashboard_api, "_analytics", lambda: _fake_analytics())
    response = TestClient(app).get("/dashboard/summary")
    assert response.status_code == 200
    body = response.json()
    assert body["total_findings"] == 1
    assert body["critical_threats"] == 1


def test_dashboard_trends(monkeypatch):
    monkeypatch.setattr(dashboard_api, "_analytics", lambda: _fake_analytics())
    response = TestClient(app).get("/dashboard/trends", params={"hours": 24})
    assert response.status_code == 200
    assert response.json()[0]["count"] == 1


def test_dashboard_distribution(monkeypatch):
    monkeypatch.setattr(dashboard_api, "_analytics", lambda: _fake_analytics())
    response = TestClient(app).get("/dashboard/distribution")
    assert response.status_code == 200
    assert response.json()["total"] == 1


def test_dashboard_recent(monkeypatch):
    monkeypatch.setattr(dashboard_api, "_analytics", lambda: _fake_analytics())
    response = TestClient(app).get("/dashboard/recent")
    assert response.status_code == 200
    assert response.json()[0]["event_id"] == "evt-1"


def test_dashboard_top_iocs(monkeypatch):
    monkeypatch.setattr(dashboard_api, "_analytics", lambda: _fake_analytics())
    response = TestClient(app).get("/dashboard/top-iocs")
    assert response.status_code == 200
    body = response.json()
    assert body["items"][0]["indicator_value"] == "CVE-2024-1234"
    assert body["total"] >= 1
    assert body["window"] == "24h"


# --------------------------------------------------------------------------- #
# IOC search + investigation
# --------------------------------------------------------------------------- #


def test_search(monkeypatch):
    monkeypatch.setattr(iocs_api, "_search", lambda: _fake_search())
    response = TestClient(app).get("/iocs/search", params={"q": "CVE-2024"})
    assert response.status_code == 200
    assert response.json()["count"] == 1


def test_search_without_query_allowed(monkeypatch):
    monkeypatch.setattr(iocs_api, "_search", lambda: _fake_search())
    response = TestClient(app).get("/iocs/search")
    assert response.status_code == 200


def test_search_browse_mode_no_query_with_type(monkeypatch):
    monkeypatch.setattr(iocs_api, "_search", lambda: _fake_search())
    response = TestClient(app).get(
        "/iocs/search", params={"indicator_type": "ipv4", "limit": 20}
    )
    assert response.status_code == 200
    assert response.json()["count"] == 1


def test_ioc_detail_found(monkeypatch):
    monkeypatch.setattr(iocs_api, "_search", lambda: _fake_search())
    response = TestClient(app).get("/iocs/cve/CVE-2024-1234")
    assert response.status_code == 200
    assert response.json()["found"] is True
    assert response.json()["distinct_sources"] == 1


# --------------------------------------------------------------------------- #
# Threat feed
# --------------------------------------------------------------------------- #


def test_threat_feed(monkeypatch):
    monkeypatch.setattr(threats_api, "_feed", lambda: _fake_threat_feed())
    response = TestClient(app).get("/threats")
    assert response.status_code == 200
    assert response.json()["count"] == 1


def test_threat_feed_source_type_filter(monkeypatch):
    captured: dict = {}

    class Fake:
        def list(self, **kwargs):
            captured.update(kwargs)
            return {"count": 1, "items": [_FINDING]}

    monkeypatch.setattr(threats_api, "_feed", lambda: Fake())
    response = TestClient(app).get("/threats", params={"source_type": "darknet"})
    assert response.status_code == 200
    assert captured["source_type"] == "darknet"


def test_threat_detail(monkeypatch):
    monkeypatch.setattr(threats_api, "_feed", lambda: _fake_threat_feed())
    response = TestClient(app).get("/threats/evt-1", params={"source_name": "darknet_paste"})
    assert response.status_code == 200
    assert response.json()["indicator_count"] == 1


def test_threat_detail_not_found(monkeypatch):
    monkeypatch.setattr(threats_api, "_feed", lambda: _fake_threat_feed())
    response = TestClient(app).get("/threats/evt-missing", params={"source_name": "darknet_paste"})
    assert response.status_code == 404


# --------------------------------------------------------------------------- #
# Alerts
# --------------------------------------------------------------------------- #


def test_alerts_list(monkeypatch):
    monkeypatch.setattr(alerts_api, "_store", lambda: _fake_alerts_store())
    monkeypatch.setattr(alerts_api, "_findings", lambda: _fake_findings())
    response = TestClient(app).get("/alerts")
    assert response.status_code == 200
    assert response.json()["count"] == 1


def test_alerts_unresolved_count(monkeypatch):
    monkeypatch.setattr(alerts_api, "_store", lambda: _fake_alerts_store())
    monkeypatch.setattr(alerts_api, "_findings", lambda: _fake_findings())
    response = TestClient(app).get("/alerts/unresolved-count")
    assert response.status_code == 200
    assert response.json()["count"] == 1


def test_alerts_update_status(monkeypatch):
    monkeypatch.setattr(alerts_api, "_store", lambda: _fake_alerts_store())
    monkeypatch.setattr(alerts_api, "_findings", lambda: _fake_findings())
    response = TestClient(app).patch("/alerts/1", params={"status": "RESOLVED"})
    assert response.status_code == 200
    assert response.json()["status"] == "NEW"


def test_alerts_update_missing(monkeypatch):
    monkeypatch.setattr(alerts_api, "_store", lambda: _fake_alerts_store())
    monkeypatch.setattr(alerts_api, "_findings", lambda: _fake_findings())
    response = TestClient(app).patch("/alerts/999", params={"status": "RESOLVED"})
    assert response.status_code == 404


# --------------------------------------------------------------------------- #
# Knowledge base + research (static content, no DB)
# --------------------------------------------------------------------------- #


def test_knowledge_catalog():
    response = TestClient(app).get("/knowledge")
    assert response.status_code == 200
    body = response.json()
    assert body["total"] > 0
    assert body["categories"]


def test_knowledge_article_found():
    response = TestClient(app).get("/knowledge/cb-01")
    assert response.status_code == 200
    assert "title" in response.json()


def test_knowledge_article_missing():
    response = TestClient(app).get("/knowledge/nope")
    assert response.status_code == 404


def test_knowledge_search():
    response = TestClient(app).get("/knowledge", params={"q": "IOC"})
    assert response.status_code == 200
    assert isinstance(response.json()["articles"], list)


def test_research_catalog():
    response = TestClient(app).get("/research")
    assert response.status_code == 200
    assert "categories" in response.json()


def test_ai_insights(monkeypatch):
    class Fake:
        def insights(self, hours=24):
            return {
                "generated_at": "2026-08-14T00:00:00+00:00",
                "window_hours": hours,
                "method": "deterministic",
                "threat_summary": {"conclusion": "no activity", "confidence": "none"},
            }

    monkeypatch.setattr(ai_api, "_service", lambda: Fake())
    response = TestClient(app).get("/ai/insights", params={"hours": 48})
    assert response.status_code == 200
    assert response.json()["window_hours"] == 48


def test_ai_ioc_explanation(monkeypatch):
    class Fake:
        def ioc_explanation(self, indicator_type, indicator_value):
            return {
                "conclusion": "tracked",
                "confidence": "low",
                "evidence": [],
                "indicator": {"type": indicator_type, "value": indicator_value},
            }

    monkeypatch.setattr(ai_api, "_service", lambda: Fake())
    response = TestClient(app).get("/ai/ioc/cve/CVE-2024-1234")
    assert response.status_code == 200
    assert response.json()["indicator"]["type"] == "cve"


def test_global_search(monkeypatch):
    class Fake:
        def search(self, query, *, limit=10):
            return {
                "query": query,
                "results": [
                    {"type": "finding", "title": "9.9.9.9", "ioc": {"type": "ipv4", "value": "9.9.9.9"}}
                ],
                "total": 1,
            }

    monkeypatch.setattr(search_api, "_search", lambda: Fake())
    response = TestClient(app).get("/search", params={"q": "9.9.9.9"})
    assert response.status_code == 200
    result = response.json()["results"][0]
    assert result["ioc"]["type"] == "ipv4"
    assert result["ioc"]["value"] == "9.9.9.9"


def test_global_search_requires_query():
    response = TestClient(app).get("/search")
    assert response.status_code == 422


# --------------------------------------------------------------------------- #
# Reports (persisted workflow state, DB-backed)
# --------------------------------------------------------------------------- #


def _fake_report_store():
    class Fake:
        def init_schema(self):
            pass

        def create_report(self, report_type, title, content, period_start=None, period_end=None):
            return {"id": 1, "report_type": report_type, "title": title, "content": content}

        def list_reports(self):
            return [{"id": 1, "report_type": "daily", "title": "Daily"}]

        def get_report(self, report_id):
            if report_id != 1:
                return None
            return {
                "id": 1,
                "report_type": "daily",
                "title": "Daily",
                "content": {"total_threats": 3, "severity_breakdown": {}, "top_iocs": []},
            }

    return Fake()


def _fake_report_service():
    class Fake:
        def generate(self, report_type, **kwargs):
            return {
                "id": 1,
                "report_type": report_type,
                "title": "Daily Threat Intelligence Report",
                "content": {"total_threats": 3, "severity_breakdown": {}, "top_iocs": []},
            }

        def list(self):
            return [{"id": 1, "report_type": "daily", "title": "Daily"}]

        def get(self, report_id):
            if report_id != 1:
                return None
            return {
                "id": 1,
                "report_type": "daily",
                "title": "Daily",
                "content": {"total_threats": 3, "severity_breakdown": {}, "top_iocs": []},
            }

        def to_csv(self, report):
            return "a,b\n1,2"

    return Fake()


def test_report_generate_bad_type():
    response = TestClient(app).post("/reports", params={"report_type": "bogus"})
    assert response.status_code == 422


def test_report_list(monkeypatch):
    monkeypatch.setattr(reports_api, "_service", lambda: _fake_report_service())
    response = TestClient(app).get("/reports")
    assert response.status_code == 200
    assert response.json()[0]["id"] == 1


def test_report_get_found(monkeypatch):
    monkeypatch.setattr(reports_api, "_service", lambda: _fake_report_service())
    response = TestClient(app).get("/reports/1")
    assert response.status_code == 200
    assert response.json()["title"] == "Daily"


def test_report_get_missing(monkeypatch):
    monkeypatch.setattr(reports_api, "_service", lambda: _fake_report_service())
    response = TestClient(app).get("/reports/999")
    assert response.status_code == 404


def test_report_export(monkeypatch):
    monkeypatch.setattr(reports_api, "_service", lambda: _fake_report_service())
    response = TestClient(app).get("/reports/1/export")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")


# --------------------------------------------------------------------------- #
# Cases + investigations + notes (persisted workflow state)
# --------------------------------------------------------------------------- #


def _fake_cases_store():
    class Fake:
        def init_schema(self):
            pass

        def list_cases(self, status=None):
            return [{"id": 1, "title": "Case", "status": "OPEN"}]

        def create_case(self, title, description="", analyst="analyst"):
            return {"id": 1, "title": title, "status": "OPEN"}

        def get_case(self, case_id):
            if case_id != 1:
                return None
            return {"id": 1, "title": "Case", "status": "OPEN", "items": []}

        def update_case_status(self, case_id, status):
            if case_id != 1:
                return None
            return {"id": 1, "title": "Case", "status": status}

        def add_case_item(self, case_id, item_type, item_ref, note=""):
            if case_id != 1:
                return None
            return {"id": 1, "case_id": 1, "item_type": item_type, "item_ref": item_ref}

        def list_investigations(self):
            return [{"id": 1, "title": "Invest"}]

        def create_investigation(self, title, **kwargs):
            return {"id": 1, "title": title}

        def get_investigation(self, investigation_id):
            if investigation_id != 1:
                return None
            return {"id": 1, "title": "Invest"}

        def add_note(self, target_type, target_id, content, author="analyst"):
            return {"id": 1, "target_type": target_type, "target_id": target_id, "content": content}

        def list_notes(self, target_type, target_id):
            return [{"id": 1, "content": "note"}]

    return Fake()


def test_cases_list(monkeypatch):
    monkeypatch.setattr(cases_api, "_store", lambda: _fake_cases_store())
    response = TestClient(app).get("/cases")
    assert response.status_code == 200
    assert response.json()[0]["title"] == "Case"


def test_cases_create(monkeypatch):
    monkeypatch.setattr(cases_api, "_store", lambda: _fake_cases_store())
    response = TestClient(app).post("/cases", params={"title": "New case"})
    assert response.status_code == 200
    assert response.json()["id"] == 1


def test_cases_get_missing(monkeypatch):
    monkeypatch.setattr(cases_api, "_store", lambda: _fake_cases_store())
    response = TestClient(app).get("/cases/999")
    assert response.status_code == 404


def test_investigations_create(monkeypatch):
    monkeypatch.setattr(cases_api, "_store", lambda: _fake_cases_store())
    response = TestClient(app).post("/investigations", params={"title": "Invest"})
    assert response.status_code == 200
    assert response.json()["title"] == "Invest"


def test_notes_create(monkeypatch):
    monkeypatch.setattr(notes_api, "_store", lambda: _fake_cases_store())
    response = TestClient(app).post(
        "/notes", params={"target_type": "finding", "target_id": "1", "content": "note"}
    )
    assert response.status_code == 200
    assert response.json()["content"] == "note"


def test_notes_list(monkeypatch):
    monkeypatch.setattr(notes_api, "_store", lambda: _fake_cases_store())
    response = TestClient(app).get("/notes", params={"target_type": "finding", "target_id": "1"})
    assert response.status_code == 200
    assert len(response.json()) == 1


# --------------------------------------------------------------------------- #
# Threat map (geo)
# --------------------------------------------------------------------------- #


def _fake_geo_service():
    class Fake:
        def distribution(self):
            return {
                "provider": "ipwho.is",
                "note": "fake",
                "total_ips": 2,
                "resolved": 1,
                "unresolved": 1,
                "countries": [{"country": "United States", "count": 1}],
            }

        def markers(self):
            return {
                "provider": "ipwho.is",
                "note": "fake",
                "count": 1,
                "markers": [
                    {
                        "id": "ip:203.0.113.5",
                        "ioc": "203.0.113.5",
                        "type": "ipv4",
                        "severity": "critical",
                        "risk_score": 95,
                        "source": "abuseipdb",
                        "event_id": "evt-1",
                        "country": "United States",
                        "country_code": "US",
                        "city": "New York",
                        "region": "New York",
                        "latitude": 40.7128,
                        "longitude": -74.006,
                        "detected_at": "2026-08-14T00:00:00+00:00",
                    }
                ],
            }

    return Fake()


def test_geo_distribution(monkeypatch):
    monkeypatch.setattr(geo_api, "_service", _fake_geo_service)
    response = TestClient(app).get("/geo/distribution")
    assert response.status_code == 200
    assert response.json()["total_ips"] == 2


def test_geo_markers(monkeypatch):
    monkeypatch.setattr(geo_api, "_service", _fake_geo_service)
    response = TestClient(app).get("/geo/markers")
    assert response.status_code == 200
    body = response.json()
    assert body["count"] == 1
    marker = body["markers"][0]
    assert marker["ioc"] == "203.0.113.5"
    assert marker["latitude"] == 40.7128
    assert marker["longitude"] == -74.006
    assert marker["severity"] == "critical"


def test_geo_markers_empty(monkeypatch):
    class Empty:
        def markers(self):
            return {"provider": None, "note": "none", "count": 0, "markers": []}

    monkeypatch.setattr(geo_api, "_service", lambda: Empty())
    response = TestClient(app).get("/geo/markers")
    assert response.status_code == 200
    assert response.json()["count"] == 0
    assert response.json()["markers"] == []

