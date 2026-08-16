from app.models.events import Indicator

from processing.extraction.service import ExtractionService

from .conftest import _event


def test_extracts_from_content_and_merges():
    event = _event()
    indicators = ExtractionService().extract(event)
    values = [(i.type, i.value) for i in indicators]
    assert ("cve", "CVE-2024-1234") in values
    assert ("ipv4", "192[.]168[.]1[.]1") in values


def test_deduplicates_repeated_indicators():
    event = _event(
        indicators=[
            Indicator(type="cve", value="CVE-2024-1234", confidence=0.98),
            Indicator(type="cve", value="CVE-2024-1234", confidence=0.98),
        ]
    )
    indicators = ExtractionService().extract(event)
    cve_hits = [i for i in indicators if i.type == "cve"]
    assert len(cve_hits) == 1


def test_empty_content_keeps_attached_indicators():
    event = _event(record={"record_id": "p-1", "title": "t", "content": ""})
    indicators = ExtractionService().extract(event)
    assert len(indicators) == 1
    assert indicators[0].value == "CVE-2024-1234"