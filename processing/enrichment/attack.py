"""Evidence-based ATT&CK technique mapping (Level 3).

Techniques are mapped ONLY when there is evidence:

1. Content mention — the collected content explicitly references a technique
   id (``T1059.001``). Resolved against a versioned MITRE ATT&CK Enterprise
   catalog (``attack_data/techniques.json``).
2. Documented CVE mapping table — a public, documented CVE -> technique
   association (see ``docs/07-LEVEL3-ATTACK.md``).

An indicator alone never produces a technique mapping. The provider degrades
gracefully: a missing/unreadable catalog yields no mapping, never a failure.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import structlog

from app.models.events import ObservationEvent

logger = structlog.get_logger(__name__)

_DATASET_PATH = Path(__file__).parent / "attack_data" / "techniques.json"

_TECHNIQUE_PATTERN = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")

# Content mention of a technique id is weaker evidence than a documented
# CVE mapping: the source may merely be describing unrelated tooling.
_CONTENT_MENTION_CONFIDENCE = 0.6

# Documented CVE -> technique associations. Each entry references a public
# attribution; see docs/07-LEVEL3-ATTACK.md for the source of each row.
_CVE_TECHNIQUE_MAPPINGS: dict[str, dict[str, Any]] = {
    "CVE-2024-3094": {
        "technique_id": "T1195.001",
        "evidence": (
            "XZ Utils backdoor (CVE-2024-3094) is publicly attributed to "
            "software-supply-chain compromise (CISA/industry reporting)."
        ),
        "mapping_confidence": 0.8,
    },
    "CVE-2021-44228": {
        "technique_id": "T1190",
        "evidence": (
            "Log4Shell (CVE-2021-44228) is widely documented as exploited "
            "against public-facing applications."
        ),
        "mapping_confidence": 0.8,
    },
}


def _normalize_cve(value: str) -> str:
    cve = value.strip().upper().replace("[.]", ".")
    return cve if cve.startswith("CVE-") else ""


class AttackCatalog:
    """Versioned ATT&CK technique catalog (id -> name, tactics)."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = path or _DATASET_PATH
        self._data: dict[str, Any] = self._load()

    def _load(self) -> dict[str, Any]:
        try:
            with open(self._path, encoding="utf-8") as fh:
                data = json.load(fh)
        except Exception:
            logger.exception("attack_catalog_load_failed", path=str(self._path))
            return {"techniques": {}, "dataset_version": "unavailable"}
        if not isinstance(data, dict) or "techniques" not in data:
            logger.error("attack_catalog_malformed", path=str(self._path))
            return {"techniques": {}, "dataset_version": "unavailable"}
        return data

    @property
    def dataset_version(self) -> str:
        return str(self._data.get("dataset_version") or "unknown")

    def resolve(self, technique_id: str) -> dict[str, Any] | None:
        found = self._data.get("techniques", {}).get(technique_id.upper())
        if not isinstance(found, dict):
            return None
        return {"name": str(found.get("name") or ""), "tactics": found.get("tactics") or []}


class AttackMappingProvider:
    """Adds evidence-based ATT&CK technique mappings to enrichment."""

    name = "attack_mapping"

    def __init__(self, catalog: AttackCatalog | None = None) -> None:
        self._catalog = catalog or AttackCatalog()

    def enrich_event(self, event: ObservationEvent) -> dict[str, Any]:
        text = " ".join(
            str(value) for value in event.record.values() if isinstance(value, str)
        )
        detected = self._detect_techniques(text)
        if not detected:
            return {}
        return {
            "attack_mapping": self._result(
                detected,
                reason="content_mention",
                evidence=event.event_id,
                confidence=_CONTENT_MENTION_CONFIDENCE,
            )
        }

    def enrich_indicator(self, indicator_type: str, value: str) -> dict[str, Any]:
        if indicator_type != "cve":
            return {}
        cve_id = _normalize_cve(value)
        entry = _CVE_TECHNIQUE_MAPPINGS.get(cve_id)
        if not entry:
            return {}
        resolved = self._catalog.resolve(str(entry["technique_id"]))
        if not resolved:
            return {}
        return {
            "attack_mapping": self._result(
                [
                    {
                        "technique_id": str(entry["technique_id"]),
                        **resolved,
                    }
                ],
                reason="cve_mapping_table",
                evidence=str(entry["evidence"]),
                confidence=float(entry.get("mapping_confidence", 0.5)),
            )
        }

    def _detect_techniques(self, text: str) -> list[dict[str, Any]]:
        """Return catalog-resolved technique mentions found in text."""
        ids: set[str] = set()
        for match in _TECHNIQUE_PATTERN.finditer(text):
            technique_id = match.group(0).upper()
            if self._catalog.resolve(technique_id):
                ids.add(technique_id)
        detected: list[dict[str, Any]] = []
        for technique_id in sorted(ids):
            resolved = self._catalog.resolve(technique_id) or {}
            detected.append({"technique_id": technique_id, **resolved})
        return detected

    def _result(
        self,
        techniques: list[dict[str, Any]],
        *,
        reason: str,
        evidence: str,
        confidence: float,
    ) -> dict[str, Any]:
        return {
            "lookup": "ok",
            "dataset_version": self._catalog.dataset_version,
            "techniques": [
                {**t, "reason": reason, "evidence": evidence, "mapping_confidence": confidence}
                for t in techniques
            ],
        }


__all__ = ["AttackCatalog", "AttackMappingProvider"]