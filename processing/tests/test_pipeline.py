import json

from processing.ingestion.pipeline import process_event

from .conftest import _event


def test_process_event_runs_full_pipeline():
    payload = _event().model_dump_json()
    result = json.loads(process_event.run(payload))

    assert result["event"]["event_id"] == "evt-pipe-1"
    assert len(result["findings"]) == 2
    assert result["event_risk_score"] > 0
    assert result["event_severity"] in ("low", "medium", "high")
    assert "source_reliability" in result["enrichment"]

    for finding in result["findings"]:
        assert 0 <= finding["risk_score"] <= 1
        assert finding["severity"] in ("low", "medium", "high")


def test_process_event_findings_carry_enrichment():
    payload = _event().model_dump_json()
    result = json.loads(process_event.run(payload))
    cve = [f for f in result["findings"] if f["indicator"]["type"] == "cve"]
    assert cve[0]["enrichment"]["cve_id"] == "CVE-2024-1234"