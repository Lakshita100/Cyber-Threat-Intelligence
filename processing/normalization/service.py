"""Normalization stage: canonicalize and deduplicate indicators.

Indicators extracted or collected may carry inconsistent casing, duplicate
entries, or values that were only partially defanged. This stage produces a
single canonical representation per (type, value) pair.
"""

from app.models.events import Indicator

_DEFANG_MAP = {
    "domain": ("[.]", "."),
    "onion": ("[.]", "."),
    "ipv4": ("[.]", "."),
    "email": ("[@]", "@"),
    "url": ("[.]", "."),
}


class NormalizationService:
    """Deduplicates indicators and normalizes their values."""

    def normalize(self, indicators: list[Indicator]) -> list[Indicator]:
        seen: set[tuple[str, str]] = set()
        normalized: list[Indicator] = []
        for indicator in indicators:
            canonical = indicator.model_copy(
                update={"value": self._canonical_value(indicator)}
            )
            key = (canonical.type, canonical.value)
            if key in seen:
                continue
            seen.add(key)
            normalized.append(canonical)
        return normalized

    def _canonical_value(self, indicator: Indicator) -> str:
        value = indicator.value.strip()
        if indicator.type in ("domain", "onion", "email"):
            value = value.lower()
        return value


__all__ = ["NormalizationService"]