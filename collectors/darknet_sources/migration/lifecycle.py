"""Migration candidate detection.

Detects when a known source appears to have moved to a new address. Uses
evidence-based signals (page structure, title similarity, content
fingerprint) rather than silent overwrites. A migration is always recorded
as a candidate and requires explicit confirmation or rejection.
"""

import difflib
import json
import re
from datetime import UTC, datetime

from ..config import DarknetSourcesSettings
from ..models.registry import SourceRecord, SourceStatus
from ..registry.repository import SourceRegistry


class MigrationDetector:
    """Signals whether a crawled page looks like a new home for a source."""

    _TITLE_TOKENS = re.compile(r"[\w-]{2,}")

    def __init__(
        self,
        registry: SourceRegistry,
        settings: DarknetSourcesSettings,
    ) -> None:
        self._registry = registry
        self._settings = settings

    def candidate_urls(self, new_url: str) -> list[SourceRecord]:
        """Existing ACTIVE sources that might have moved to ``new_url``.

        A source is a candidate if it is not already using this URL and it
        has an onion address (migrations apply to relocated .onion hosts).
        """
        matches: list[SourceRecord] = []
        for source in self._registry.list_sources():
            if source.current_url == new_url:
                continue
            if not source.onion_address:
                continue
            matches.append(source)
        return matches

    def assess(
        self,
        new_url: str,
        new_title: str,
        new_body: str,
        old_source: SourceRecord,
    ) -> float:
        """Return a migration confidence in [0, 1] for old_source -> new_url.

        Title similarity is the dominant signal (source titles rarely change
        on migration); structural fingerprint similarity is a supporting
        signal weighted lower because page content legitimately shifts.
        """
        last = self._registry.last_document(old_source.source_id)
        old_title = (last or {}).get("title", "") or old_source.current_url.rsplit("/", 1)[-1]
        title_similarity = self._title_similarity(old_title, new_title)

        structure = self.structure_signature(new_body)
        old_sig = old_source.source_fingerprint or self.structure_signature(
            (last or {}).get("content_hash", "")
        )
        fingerprint_similarity = self._fingerprint_similarity(old_sig, structure) if old_sig else 0.0

        return round(0.7 * title_similarity + 0.3 * fingerprint_similarity, 3)

    def _title_similarity(self, a: str, b: str) -> float:
        if not a or not b:
            return 0.0
        a_tokens = self._TITLE_TOKENS.findall(a.lower())
        b_tokens = self._TITLE_TOKENS.findall(b.lower())
        if not a_tokens or not b_tokens:
            return 0.0
        return difflib.SequenceMatcher(None, a_tokens, b_tokens).ratio()

    @staticmethod
    def structure_signature(body: str) -> str:
        """A coarse structural fingerprint of a page.

        Prefers HTML tag tokens but falls back to significant text words so
        the signature is still meaningful for already-sanitized text (from
        which tags have been stripped). Public so other components can
        persist fingerprints at crawl time.
        """
        tags = re.findall(r"<\s*([a-zA-Z][a-zA-Z0-9]*)", body)
        if tags:
            counts: dict[str, int] = {}
            for token in tags:
                token = token.lower()
                counts[token] = counts.get(token, 0) + 1
            top = [token for token, _ in sorted(counts.items(), key=lambda kv: -kv[1])[:100]]
            return json.dumps(top)

        words = re.findall(r"[a-zA-Z]{4,}", body)
        word_counts: dict[str, int] = {}
        for token in words:
            token = token.lower()
            word_counts[token] = word_counts.get(token, 0) + 1
        top = [token for token, _ in sorted(word_counts.items(), key=lambda kv: -kv[1])[:100]]
        return json.dumps(top)

    @staticmethod
    def _fingerprint_similarity(a: str, b: str) -> float:
        """Jaccard similarity over the structural token sets.

        Set-based (rather than frequency-based) similarity tolerates content
        that legitimately changes across a migration while still rejecting
        unrelated pages.
        """
        if not a or not b:
            return 0.0
        try:
            a_set = set(json.loads(a))
            b_set = set(json.loads(b))
        except (ValueError, TypeError):
            return 0.0
        if not a_set or not b_set:
            return 0.0
        return len(a_set & b_set) / len(a_set | b_set)


class MigrationService:
    """Records, confirms, and rejects migration candidates."""

    def __init__(
        self,
        registry: SourceRegistry,
        settings: DarknetSourcesSettings,
        detector: MigrationDetector | None = None,
    ) -> None:
        self._registry = registry
        self._settings = settings
        self._detector = detector or MigrationDetector(registry, settings)

    def record_candidate(
        self,
        old_source: SourceRecord,
        new_url: str,
        confidence: float,
        evidence: str = "",
    ) -> int:
        return self._registry.add_migration_candidate(
            old_source_id=old_source.source_id,
            new_url=new_url,
            confidence=confidence,
            evidence=evidence,
        )

    def confirm(self, candidate_id: int) -> SourceRecord:
        candidate = self._candidate(candidate_id)
        old = self._registry.get_source(candidate["old_source_id"])
        if not old:
            raise LookupError("old source no longer in registry")

        now = datetime.now(UTC).isoformat()

        # mark the old source as MIGRATED but keep its history
        self._registry.update_source_status(
            old.source_id,
            SourceStatus.MIGRATED,
        )
        self._registry.add_address(
            old.source_id, candidate["new_url"], status="migrated_to"
        )

        self._registry.update_migration_candidate(
            candidate_id,
            status="CONFIRMED",
            resolved_at=now,
            new_source_id=old.source_id,
        )
        return self._registry.get_source(old.source_id) or old

    def reject(self, candidate_id: int) -> None:
        now = datetime.now(UTC).isoformat()
        self._registry.update_migration_candidate(
            candidate_id, status="REJECTED", resolved_at=now
        )

    def pending(self) -> list[dict]:
        return self._registry.migration_candidates(status="PENDING")

    def _candidate(self, candidate_id: int) -> dict:
        for candidate in self._registry.migration_candidates():
            if candidate["candidate_id"] == candidate_id:
                return candidate
        raise LookupError(f"migration candidate not found: {candidate_id}")


__all__ = ["MigrationDetector", "MigrationService"]