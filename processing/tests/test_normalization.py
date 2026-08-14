from app.models.events import Indicator

from processing.normalization.service import NormalizationService


def test_lowercases_domain_values():
    indicators = [
        Indicator(type="domain", value="EvilCorp[.]COM", confidence=0.9),
        Indicator(type="domain", value="evilcorp[.]com", confidence=0.9),
    ]
    result = NormalizationService().normalize(indicators)
    assert len(result) == 1
    assert result[0].value == "evilcorp[.]com"


def test_preserves_case_sensitive_types():
    indicators = [Indicator(type="cve", value="CVE-2024-1234", confidence=0.98)]
    result = NormalizationService().normalize(indicators)
    assert result[0].value == "CVE-2024-1234"


def test_deduplicates_exact_duplicates():
    indicators = [
        Indicator(type="ipv4", value="192[.]168[.]1[.]1", confidence=0.9),
        Indicator(type="ipv4", value="192[.]168[.]1[.]1", confidence=0.9),
    ]
    assert len(NormalizationService().normalize(indicators)) == 1