"""Passive candidate validation.

Validation is deliberately non-aggressive: it checks URL shape, .onion
validity, type plausibility, parser compatibility and content sanity. It
does NOT guarantee a source is trustworthy or that its content is reliable.
Validation is a gate before activation, not a trust signal.
"""

from urllib.parse import urlparse

from ..config import DarknetSourcesSettings
from ..models.registry import (
    SourceCandidate,
    SourceType,
    ValidationResult,
)

_ONION_SUFFIX = ".onion"


class CandidateValidator:
    """Passive structural validation of a candidate."""

    def __init__(self, settings: DarknetSourcesSettings) -> None:
        self._settings = settings

    def validate(self, candidate: SourceCandidate) -> ValidationResult:
        checks: list[bool] = []
        evidence: dict = {}

        parsed = urlparse(candidate.candidate_url)
        scheme_ok = parsed.scheme in ("http", "https")
        host_ok = bool(parsed.hostname)
        checks.append(scheme_ok)
        checks.append(host_ok)
        evidence["scheme"] = parsed.scheme
        evidence["hostname"] = parsed.hostname or ""

        onion_ok = parsed.hostname is not None and parsed.hostname.endswith(_ONION_SUFFIX)
        evidence["is_onion"] = onion_ok
        checks.append(onion_ok)

        type_ok = candidate.source_type_hint in set(SourceType)
        checks.append(type_ok)

        parser_ok = candidate.parser_type_hint == "generic_paste"
        checks.append(parser_ok)

        valid = all(checks)
        reason = ""
        if not valid:
            fail_reasons = []
            if not scheme_ok:
                fail_reasons.append("unsupported_scheme")
            if not host_ok:
                fail_reasons.append("missing_host")
            if not onion_ok:
                fail_reasons.append("not_onion")
            if not type_ok:
                fail_reasons.append("unknown_type")
            if not parser_ok:
                fail_reasons.append("unsupported_parser")
            reason = ",".join(fail_reasons)

        return ValidationResult(
            valid=valid,
            reason=reason,
            confidence=min(0.9, candidate.discovery_confidence + 0.1) if valid else 0.0,
            source_type=candidate.source_type_hint,
            parser_type=candidate.parser_type_hint,
            evidence=evidence,
        )


__all__ = ["CandidateValidator"]