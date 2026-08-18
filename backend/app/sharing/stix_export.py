"""STIX 2.1 export of persisted findings.

Builds a STIX 2.1 bundle from the persisted findings repository, applying the
same read-side filters as the findings API. Objects are deduplicated by their
deterministic ids so repeated exports are idempotent; duplicate control can be
turned off to emit one object per finding row.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

import stix2

from app.services.findings import FindingsRepository

from . import stix_mapping as mapping
from .config import SharingSettings

#: Cap on findings fetched to build one TAXII object page.
_MAX_FETCH = 10_000


class StixExporter:
    """Exports persisted findings as a STIX 2.1 bundle."""

    def __init__(
        self,
        repository: FindingsRepository,
        settings: SharingSettings,
    ) -> None:
        self._repository = repository
        self._settings = settings

    def export_bundle(
        self,
        *,
        severity: str | None = None,
        indicator_type: str | None = None,
        source_name: str | None = None,
        event_id: str | None = None,
        limit: int = 1000,
        offset: int = 0,
        dedupe: bool = True,
    ) -> stix2.Bundle:
        """Return a STIX bundle for the filtered findings.

        ``dedupe=True`` (default) merges findings that map to the same
        deterministic STIX object id (same indicator/vulnerability value
        reported by different events) so the bundle contains one object per
        unique indicator. Per-event ``ObservedData``/``Report`` wrappers are
        always emitted and reference the objects of that event. When
        ``dedupe=False`` every finding row produces a full object set.

        ``limit``/``offset`` are finding-row pagination, matching the read
        API; TAXII object pagination is handled by :meth:`export_objects`.
        """
        rows = self._repository.list(
            limit=limit,
            offset=offset,
            severity=severity,
            indicator_type=indicator_type,
            source_name=source_name,
            event_id=event_id,
        )
        return self.bundle_from_rows(rows, dedupe=dedupe)

    def export_objects(
        self,
        *,
        severity: str | None = None,
        indicator_type: str | None = None,
        source_name: str | None = None,
        event_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Return a page of STIX objects plus whether more remain.

        Unlike :meth:`export_bundle`, pagination here is over the *objects*
        of the export (TAXII semantics): the full filtered finding set is
        mapped, then ``limit`` objects starting at ``offset`` are returned.
        Object order is deterministic (deduped ids) so cursors are stable.
        """
        rows = self._repository.list(
            limit=_MAX_FETCH,
            offset=0,
            severity=severity,
            indicator_type=indicator_type,
            source_name=source_name,
            event_id=event_id,
        )
        bundle = self.bundle_from_rows(rows, dedupe=True)
        all_objects = json.loads(bundle.serialize()).get("objects", [])
        page = all_objects[offset : offset + limit]
        more = offset + limit < len(all_objects)
        return page, more

    def bundle_from_rows(
        self,
        rows: Iterable[dict[str, Any]],
        *,
        dedupe: bool = True,
    ) -> stix2.Bundle:
        """Build a STIX bundle from finding row dicts.

        Each event keeps its provenance row so the ObservedData/Report
        wrappers carry the event metadata, while indicator objects are
        merged by deterministic id when ``dedupe`` is on.
        """
        objects: list[Any] = []
        seen_ids: set[str] = set()
        identity_ids: set[str] = set()
        # event_id -> (provenance row, {"sco": [...], "report": [...]})
        events: dict[str, tuple[dict[str, Any], dict[str, list[str]]]] = {}

        for row in rows:
            created_at = self._parse_created_at(row)
            event_id = str(row.get("event_id") or "")

            identity = self._identity_for_row(row)
            if identity is not None and identity.id not in identity_ids:
                identity_ids.add(identity.id)
                objects.append(identity)

            produced = mapping.map_finding(
                row,
                settings=self._settings,
                created_at=created_at,
                sco_refs=[],
                report_refs=[],
            )

            kept: list[Any] = []
            for obj in produced:
                if dedupe and obj.id in seen_ids:
                    continue
                if dedupe:
                    seen_ids.add(obj.id)
                kept.append(obj)

            for obj in kept:
                objects.append(obj)

            entry = events.setdefault(event_id, (row, {"sco": [], "report": []}))
            for obj in produced:
                if isinstance(obj, mapping._SCO_TYPES):
                    entry[1]["sco"].append(obj.id)
                entry[1]["report"].append(obj.id)

        for event_id, (row, refs) in events.items():
            if not refs["report"]:
                continue
            created_at = self._parse_created_at(row)
            report_refs = [*refs["report"]]
            if refs["sco"]:
                objects.append(
                    mapping.observed_data_from_finding(
                        row,
                        settings=self._settings,
                        observed_at=created_at,
                        sco_refs=refs["sco"],
                    )
                )
                report_refs.append(mapping.observed_data_id(event_id))
            objects.append(
                mapping.report_from_finding(
                    row,
                    settings=self._settings,
                    published_at=created_at,
                    object_refs=report_refs,
                )
            )

        return stix2.Bundle(
            objects=objects,
            allow_custom=True,
        )

    def _identity_for_row(self, row: dict[str, Any]) -> stix2.Identity | None:
        return mapping.identity_for_source(
            str(row.get("source_name") or ""),
            str(row.get("source_type") or ""),
        )

    @staticmethod
    def _parse_created_at(row: dict[str, Any]) -> datetime:
        raw = row.get("created_at")
        if isinstance(raw, datetime):
            return raw if raw.tzinfo else raw.replace(tzinfo=UTC)
        try:
            return datetime.fromisoformat(str(raw))
        except (ValueError, TypeError):
            return datetime.now(UTC)


__all__ = ["StixExporter"]