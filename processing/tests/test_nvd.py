from unittest.mock import Mock

import pytest
import requests

from processing.enrichment.nvd import NvdClient, NvdSettings


def _client(get_result):
    client = NvdClient(NvdSettings(max_retries=1))
    client._fetch = Mock(side_effect=get_result)
    return client


def test_lookup_normalizes_cve_id_and_caches():
    calls = []

    def fake_fetch(cve_id):
        calls.append(cve_id)
        return {"cve_id": cve_id, "lookup": "ok", "cvss": 10.0}

    client = _client(fake_fetch)
    assert client.lookup("cve-2021-44228")["cvss"] == 10.0
    assert client.lookup("CVE-2021-44228")["cvss"] == 10.0
    assert calls == ["CVE-2021-44228"]


def test_parse_extracts_cvss_severity_and_references():
    payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2021-44228",
                    "published": "2021-12-10T10:00:00.000",
                    "descriptions": [
                        {"lang": "en", "value": "Log4Shell RCE"}
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "cvssData": {
                                    "baseScore": 10.0,
                                    "baseSeverity": "CRITICAL",
                                }
                            }
                        ]
                    },
                    "references": [{"url": "https://nvd.nist.gov/vuln/detail/foo"}],
                }
            }
        ]
    }
    parsed = NvdClient._parse(payload)
    assert parsed["cvss"] == 10.0
    assert parsed["severity"] == "CRITICAL"
    assert parsed["description"] == "Log4Shell RCE"
    assert parsed["lookup"] == "ok"
    assert len(parsed["references"]) == 1


def test_fetch_handles_404():
    response = Mock(status_code=404)
    client = NvdClient(NvdSettings(max_retries=1))
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr("processing.enrichment.nvd.requests.get", lambda *a, **k: response)
        result = client._fetch("CVE-0000-0001")
    assert result["lookup"] == "not_found"
    assert result["cvss"] is None


def test_fetch_degrades_on_connection_error():
    client = NvdClient(NvdSettings(max_retries=1))
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(
            "processing.enrichment.nvd.requests.get",
            Mock(side_effect=requests.ConnectionError("boom")),
        )
        result = client._fetch("CVE-2024-1234")
    assert result["lookup"] == "error"
    assert result["cvss"] is None