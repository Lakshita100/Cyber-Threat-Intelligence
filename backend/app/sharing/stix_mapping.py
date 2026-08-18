"""STIX 2.1 mapping from persisted findings.

Consumes the frozen Level 3 contract: only entities that the platform can
populate with evidence are emitted. The reserved entities from the contract
(``ThreatActor``, ``Malware``, ``Campaign``, ``Tool``) are **never**
fabricated; CVE findings map to STIX ``Vulnerability`` objects, indicators
map to STIX ``Indicator`` objects with STIX patterns, each reporting source
maps to an ``Identity``, and events map to ``ObservedData`` plus a ``Report``.

Object ids are deterministic (uuid5 over the stable platform key) so exports
are idempotent and repeat exports never duplicate objects.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from typing import Any

import stix2

from .config import SharingSettings
from .defang import assert_machine_readable

#: STIX pattern type => STIX object path used to build the pattern.
_PATTERN_PATHS: dict[str, str] = {
    "ipv4": "ipv4-addr:value",
    "ipv6": "ipv6-addr:value",
    "domain": "domain-name:value",
    "onion": "domain-name:value",
    "email": "email-addr:value",
    "url": "url:value",
}

_HASH_PATTERNS: dict[str, str] = {
    "md5": "file:hashes.MD5",
    "sha1": "file:hashes.'SHA-1'",
    "sha256": "file:hashes.'SHA-256'",
}

_HASH_NAMES: dict[str, str] = {
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha256": "SHA-256",
}

_IDENTITY_CLASS = "organization"
_NAMESPACE = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")

#: The SCO types this platform emits (used by the exporter to distinguish
#: SCO references, which ObservedData may legally point at, from SDOs).
_SCO_TYPES = (
    stix2.IPv4Address,
    stix2.IPv6Address,
    stix2.DomainName,
    stix2.EmailAddress,
    stix2.URL,
    stix2.File,
)


def _uuid5(*parts: str) -> str:
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()
    return str(uuid.uuid5(_NAMESPACE, digest))


def _parse_ts(value: str | datetime | None) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def identity_for_source(source_name: str, source_type: str) -> stix2.Identity:
    """Return a deterministic STIX Identity for a reporting source."""
    identity_class = _IDENTITY_CLASS
    return stix2.Identity(
        id=f"identity--{_uuid5('identity', source_name, source_type)}",
        name=source_name or "unknown",
        identity_class=identity_class,
        description=f"Reporting source {source_name or 'unknown'} ({source_type})",
        custom_properties={"x_source_type": source_type},
    )


def indicator_pattern(indicator_type: str, machine_value: str) -> str:
    """Build a valid STIX 2.1 pattern for an indicator value."""
    if indicator_type in _PATTERN_PATHS:
        return f"[{_PATTERN_PATHS[indicator_type]} = '{machine_value}']"
    if indicator_type in _HASH_PATTERNS:
        return f"[{_HASH_PATTERNS[indicator_type]} = '{machine_value}']"
    raise ValueError(f"unsupported indicator type for STIX pattern: {indicator_type!r}")


def vulnerability_from_finding(
    finding: dict[str, Any],
    *,
    settings: SharingSettings,
) -> stix2.Vulnerability:
    """Map a CVE finding to a STIX Vulnerability object."""
    cve_id = str(finding.get("indicator_value") or "").upper()
    enrichment = finding.get("enrichment") or {}
    description = enrichment.get("description") or ""
    references = enrichment.get("references") or []
    external = [
        {"source_name": "NVD", "external_id": cve_id},
        *[{"source_name": "reference", "url": u} for u in references if isinstance(u, str)],
    ]

    custom = {
        "x_risk_score": finding.get("risk_score"),
        "x_severity": finding.get("severity"),
    }

    return stix2.Vulnerability(
        id=f"vulnerability--{_uuid5('vulnerability', cve_id)}",
        name=cve_id,
        description=description or f"{cve_id} reported by the platform",
        created_by_ref=(
            identity_for_source(
                finding.get("source_name", ""), finding.get("source_type", "")
            ).id
        ),
        external_references=external,
        custom_properties=custom,
    )


def sco_from_finding(
    finding: dict[str, Any],
    *,
    settings: SharingSettings,
) -> stix2.SCO:
    """Map a non-CVE finding to its STIX Cyber-observable Object (SCO).

    The SCO is the machine-readable observable for the indicator value and is
    what ``ObservedData.object_refs`` may legally reference.
    """
    indicator_type = str(finding.get("indicator_type") or "")
    defanged_value = str(finding.get("indicator_value") or "")
    machine_value = assert_machine_readable(defanged_value, indicator_type)
    sco_id = f"{_sco_type(indicator_type)}--{_uuid5('sco', indicator_type, machine_value)}"

    if indicator_type == "ipv4":
        return stix2.IPv4Address(id=sco_id, value=machine_value)
    if indicator_type == "ipv6":
        return stix2.IPv6Address(id=sco_id, value=machine_value)
    if indicator_type == "domain":
        return stix2.DomainName(id=sco_id, value=machine_value)
    if indicator_type == "onion":
        return stix2.DomainName(id=sco_id, value=machine_value)
    if indicator_type == "email":
        return stix2.EmailAddress(id=sco_id, value=machine_value)
    if indicator_type == "url":
        return stix2.URL(id=sco_id, value=machine_value)
    if indicator_type in _HASH_NAMES:
        return stix2.File(
            id=sco_id,
            hashes={_HASH_NAMES[indicator_type]: machine_value},
        )
    raise ValueError(f"unsupported indicator type for SCO: {indicator_type!r}")


def _sco_type(indicator_type: str) -> str:
    if indicator_type in ("ipv4",):
        return "ipv4-addr"
    if indicator_type in ("ipv6",):
        return "ipv6-addr"
    if indicator_type in ("domain", "onion"):
        return "domain-name"
    if indicator_type == "email":
        return "email-addr"
    if indicator_type == "url":
        return "url"
    if indicator_type in _HASH_NAMES:
        return "file"
    raise ValueError(f"unsupported indicator type for SCO: {indicator_type!r}")


def indicator_from_finding(
    finding: dict[str, Any],
    *,
    settings: SharingSettings,
    created_at: datetime,
) -> stix2.Indicator:
    """Map a non-CVE finding to a STIX Indicator with a STIX pattern."""
    indicator_type = str(finding.get("indicator_type") or "")
    defanged_value = str(finding.get("indicator_value") or "")
    machine_value = assert_machine_readable(defanged_value, indicator_type)

    pattern = indicator_pattern(indicator_type, machine_value)

    identity = identity_for_source(
        finding.get("source_name", ""), finding.get("source_type", "")
    )

    custom = {
        "x_platform_type": indicator_type,
        "x_defanged": defanged_value,
        "x_risk_score": finding.get("risk_score"),
        "x_severity": finding.get("severity"),
    }

    return stix2.Indicator(
        id=f"indicator--{_uuid5('indicator', indicator_type, machine_value)}",
        name=machine_value,
        description=(
            f"{indicator_type} indicator {machine_value} "
            f"reported by {finding.get('source_name') or 'unknown'}"
        ),
        pattern=pattern,
        pattern_type="stix",
        valid_from=created_at,
        created=created_at,
        modified=created_at,
        created_by_ref=identity.id,
        confidence=_confidence_to_stix(finding.get("confidence")),
        labels=["osint"],
        custom_properties=custom,
    )


def _confidence_to_stix(value: Any) -> int | None:
    """Convert the platform's 0..1 confidence to STIX's integer 0..100."""
    if value is None:
        return None
    try:
        return max(0, min(100, round(float(value) * 100)))
    except (TypeError, ValueError):
        return None


def observed_data_id(event_id: str) -> str:
    """Return the deterministic id used for an event's ObservedData."""
    return f"observed-data--{_uuid5('observed-data', event_id)}"


def observed_data_from_finding(
    finding: dict[str, Any],
    *,
    settings: SharingSettings,
    observed_at: datetime,
    sco_refs: list[str],
) -> stix2.ObservedData:
    """Map an event to a STIX ObservedData object.

    ``object_refs`` legally references SCOs only; pass the SCO ids of the
    event's indicators. ``number_observed`` is set to 1: the event is a
    single observation of those observables by the reporting source.
    """
    return stix2.ObservedData(
        id=observed_data_id(str(finding.get("event_id") or "")),
        first_observed=observed_at,
        last_observed=observed_at,
        number_observed=1,
        object_refs=sco_refs,
        created_by_ref=(
            identity_for_source(
                finding.get("source_name", ""), finding.get("source_type", "")
            ).id
        ),
    )


def report_from_finding(
    finding: dict[str, Any],
    *,
    settings: SharingSettings,
    published_at: datetime,
    object_refs: list[str],
) -> stix2.Report:
    """Map an event to a STIX Report referencing its objects.

    Reports may reference any SDOs and SCOs (indicators, vulnerabilities,
    observed data, SCOs) so ``object_refs`` includes everything produced for
    the event.
    """
    event_id = str(finding.get("event_id") or "")
    return stix2.Report(
        id=f"report--{_uuid5('report', event_id)}",
        name=f"OSINT CTI event {event_id}",
        description=(
            f"Observation {event_id} from "
            f"{finding.get('source_name') or 'unknown'}"
        ),
        published=published_at,
        object_refs=object_refs,
        created_by_ref=(
            identity_for_source(
                finding.get("source_name", ""), finding.get("source_type", "")
            ).id
        ),
        custom_properties={
            "x_source_url": finding.get("source_url"),
            "x_record_id": finding.get("record_id"),
        },
    )


def map_finding(
    finding: dict[str, Any],
    *,
    settings: SharingSettings,
    created_at: datetime,
    sco_refs: list[str],
    report_refs: list[str],
) -> list[Any]:
    """Map a single finding to its STIX objects.

    CVE findings map to a Vulnerability; other findings map to an SCO plus an
    Indicator. An ObservedData (referencing ``sco_refs``) and a Report
    (referencing ``report_refs``) are emitted per event by the exporter, which
    passes the aggregated references for the event.
    """
    objects: list[Any] = []
    indicator_type = str(finding.get("indicator_type") or "")
    if indicator_type == "cve":
        objects.append(
            vulnerability_from_finding(finding, settings=settings)
        )
    else:
        objects.append(sco_from_finding(finding, settings=settings))
        objects.append(
            indicator_from_finding(finding, settings=settings, created_at=created_at)
        )
    return objects


__all__ = [
    "identity_for_source",
    "indicator_from_finding",
    "indicator_pattern",
    "map_finding",
    "observed_data_from_finding",
    "observed_data_id",
    "report_from_finding",
    "sco_from_finding",
    "vulnerability_from_finding",
]