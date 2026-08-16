"""Tests for sanitization, parsing and IOC extraction with evidence."""

from collectors.darknet_sources.extraction import EvidenceExtractor
from collectors.darknet_sources.parsers.generic import GenericPasteParser
from collectors.darknet_sources.sanitization import SanitizationPipeline


def test_sanitizer_removes_dangerous_tags(fixture_content) -> None:
    pipeline = SanitizationPipeline()
    raw = fixture_content("paste_malicious_html.html")
    result = pipeline.run(raw)

    assert "<script" not in result.content_clean
    assert "<iframe" not in result.content_clean
    assert "<form" not in result.content_clean
    assert "document.write" not in result.content_clean
    assert "onclick" not in result.content_clean
    assert result.content_hash
    assert result.raw_content_hash != result.content_hash


def test_sanitizer_handles_malformed_html(fixture_content) -> None:
    pipeline = SanitizationPipeline()
    result = pipeline.run(fixture_content("paste_malformed.html"))
    assert "198.51.100.23" in result.content_clean


def test_generic_parser_extracts_title_and_content(fixture_content) -> None:
    parser = GenericPasteParser()
    parsed = parser.parse(
        fixture_content("paste_basic.html"),
        "http://example.onion/paste1",
    )
    assert "Breach dump sample" in parsed.title
    assert "attacker@example.com" in parsed.content
    assert parsed.source_url == "http://example.onion/paste1"
    assert parsed.record_id.startswith("dp-")


def test_parser_handles_malformed_markup(fixture_content) -> None:
    parser = GenericPasteParser()
    parsed = parser.parse(fixture_content("paste_malformed.html"), "http://x.onion/")
    assert "198.51.100.23" in parsed.content


def test_extractor_attaches_evidence(fixture_content) -> None:
    pipeline = SanitizationPipeline()
    clean = pipeline.run(fixture_content("paste_basic.html")).content_clean

    extractor = EvidenceExtractor()
    indicators = extractor.extract(clean)

    assert len(indicators) >= 4
    ip = next(i for i in indicators if i.type == "ipv4")
    assert ip.value == "203.0.113.42"
    assert ip.defanged_value == "203[.]0[.]113[.]42"
    assert ip.evidence.evidence_span != ""
    assert ip.evidence.evidence_start >= 0

    onion = next(i for i in indicators if i.type == "onion")
    assert "[.]onion" in onion.defanged_value or "[.]" in onion.defanged_value


def test_extractor_skips_sanitized_junk(fixture_content) -> None:
    pipeline = SanitizationPipeline()
    clean = pipeline.run(fixture_content("paste_malicious_html.html")).content_clean

    extractor = EvidenceExtractor()
    indicators = extractor.extract(clean)

    # the malicious payload was removed by sanitization
    assert "document.write" not in clean
    assert all(i.type in {"ipv4", "email"} for i in indicators)
