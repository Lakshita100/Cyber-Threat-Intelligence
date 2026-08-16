"""Evidence-preserving IOC extraction.

Extraction is deterministic and regex-based; it never depends on an LLM to
invent indicators. It reuses the collector's ``IocExtractor`` and
``Defender`` and attaches provenance to every extracted value.
"""

from app.models.events import Indicator

from collectors.darknet_paste.defanger import Defender
from collectors.darknet_paste.ioc_extractor import IocExtractor

from .models.document import EvidenceSpan, ExtractedIndicator


class EvidenceExtractor:
    """Extracts indicators and builds evidence-preserving records.

    Each extracted indicator keeps its raw value, a normalized machine
    readable value, a defanged display value, and the exact text span where
    it was found. Extraction is not a threat verdict.
    """

    def __init__(
        self,
        extractor: IocExtractor | None = None,
        defender: Defender | None = None,
    ) -> None:
        self._extractor = extractor or IocExtractor()
        self._defender = defender or Defender()

    def extract(self, content: str) -> list[ExtractedIndicator]:
        raw_indicators = self._extractor.extract(content)
        extracted: list[ExtractedIndicator] = []
        for indicator in raw_indicators:
            defanged = self._defender.defang(indicator)
            extracted.append(
                ExtractedIndicator(
                    type=indicator.type,
                    value=indicator.value,
                    normalized_value=defanged.value if indicator.defanged else indicator.value,
                    defanged_value=defanged.value,
                    confidence=indicator.confidence,
                    evidence=self._build_evidence(indicator, content),
                )
            )
        return extracted

    @staticmethod
    def _build_evidence(indicator: Indicator, content: str) -> EvidenceSpan:
        """Locate the first occurrence of the value in the content."""
        start = content.find(indicator.value)
        end = start + len(indicator.value) if start != -1 else -1
        span = content[max(start - 40, 0) : end + 40] if start != -1 else ""
        return EvidenceSpan(
            indicator_type=indicator.type,
            value=indicator.value,
            evidence_span=span,
            evidence_start=start,
            evidence_end=end,
            extraction_method="regex_deterministic",
            confidence=indicator.confidence,
            raw_reference="content_sanitized",
        )


__all__ = ["EvidenceExtractor"]