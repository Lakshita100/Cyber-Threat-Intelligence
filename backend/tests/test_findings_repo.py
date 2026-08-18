from datetime import UTC
from unittest.mock import MagicMock

import psycopg

from app.services.findings import FindingsRepository


def _repo(rows=None, row=None):
    repo = FindingsRepository("postgresql://unused")
    mock_conn = MagicMock()
    mock_cursor_result = MagicMock()
    mock_cursor_result.fetchall.return_value = rows or []
    mock_cursor_result.fetchone.return_value = row
    mock_conn.execute.return_value = mock_cursor_result
    repo._dsn = "postgresql://unused"
    return repo, mock_conn


def test_list_builds_filters(monkeypatch):
    repo, _ = _repo(rows=[])

    def fake_connect(dsn, **kwargs):
        return MagicMock().__enter__.return_value

    monkeypatch.setattr(psycopg, "connect", fake_connect)
    result = repo.list(severity="high", indicator_type="cve")
    assert result == []


def test_row_to_dict_parses_enrichment_json():
    import json
    from datetime import datetime

    from app.services.findings import _row_to_dict

    raw = {
        "id": 1,
        "event_id": "e",
        "source_name": "s",
        "source_type": "t",
        "source_url": None,
        "record_id": None,
        "indicator_type": "cve",
        "indicator_value": "CVE-1",
        "defanged": False,
        "confidence": 0.9,
        "enrichment": json.dumps({"cvss": 9.8}),
        "risk_score": 0.9,
        "severity": "high",
        "created_at": datetime(2026, 1, 1, tzinfo=UTC),
    }
    d = _row_to_dict(raw)
    assert d["enrichment"] == {"cvss": 9.8}
    assert d["created_at"].endswith("+00:00")