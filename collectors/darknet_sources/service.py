"""Service orchestration: the crawl pipeline.

Wires the registry, transport, sanitization, parsing, extraction, health and
migration services into one fail-closed crawl routine. A failed crawl of one
source never raises past this layer's own bookkeeping; the outcome is
persisted and the error is contained so other collectors are unaffected.
"""

import time
from datetime import datetime, timezone

from .config import DarknetSourcesSettings
from .errors import TransportError
from .health.lifecycle import SourceHealth
from .migration.lifecycle import MigrationDetector, MigrationService
from .models.document import SourceDocument
from .models.registry import SourceRecord, SourceStatus
from .parsers.registry import ParserRegistry
from .publisher import SourceEventPublisher
from .registry.repository import SourceRegistry
from .sanitization import SanitizationPipeline
from .transport.tor import Transport


class DarknetSourceCrawler:
    """Crawls a single registry source through the full pipeline."""

    def __init__(
        self,
        registry: SourceRegistry,
        settings: DarknetSourcesSettings,
        transport: Transport,
        parser_registry: ParserRegistry | None = None,
        sanitizer: SanitizationPipeline | None = None,
        health: SourceHealth | None = None,
        migration: MigrationService | None = None,
        publisher: SourceEventPublisher | None = None,
    ) -> None:
        self._registry = registry
        self._settings = settings
        self._transport = transport
        self._parser_registry = parser_registry or ParserRegistry()
        self._sanitizer = sanitizer or SanitizationPipeline()
        self._health = health or SourceHealth(registry, settings)
        self._migration = migration or MigrationService(registry, settings)
        self._publisher = publisher or SourceEventPublisher(settings)

    def crawl(self, source: SourceRecord) -> SourceDocument | None:
        """Fetch, sanitize, parse, extract, record and publish one source.

        Returns the published document on success or ``None`` on failure
        (after recording the failure observation). Never raises for an
        individual source failure.
        """
        if source.status in (SourceStatus.BLOCKED, SourceStatus.DISABLED):
            return None

        started = time.monotonic()
        try:
            result = self._transport.fetch(source.current_url)
        except TransportError as exc:
            self._record_failure(source, error_category="transport", error_message=str(exc))
            return None

        latency_ms = int((time.monotonic() - started) * 1000)
        fetched_at = datetime.now(timezone.utc)

        try:
            return self._process(source, result.body, fetched_at, latency_ms)
        except Exception as exc:  # noqa: BLE001 - contain any per-source failure
            self._record_failure(
                source,
                error_category="processing",
                error_message=f"{type(exc).__name__}: {exc}",
            )
            return None

    def _process(
        self,
        source: SourceRecord,
        raw_html: str,
        fetched_at: datetime,
        latency_ms: int,
    ) -> SourceDocument:
        from .extraction import EvidenceExtractor
        from .parsers.generic import GenericPasteParser

        sanitized = self._sanitizer.run(raw_html)
        parser = GenericPasteParser()
        # Structural parse reads the raw HTML as data only; selectolax never
        # executes or loads external resources. Extension content is read
        # exclusively from the sanitized text below.
        parsed = parser.parse(raw_html, source.current_url)

        extractor = EvidenceExtractor()
        indicators = extractor.extract(sanitized.content_clean)

        document = SourceDocument(
            document_id=parsed.record_id,
            source_id=source.source_id,
            source_url=source.current_url,
            collected_at=fetched_at,
            published_at=parsed.published_at,
            title=parsed.title,
            author=parsed.author,
            content_clean=sanitized.content_clean,
            content_hash=sanitized.content_hash,
            raw_content_hash=sanitized.raw_content_hash,
            indicators=indicators,
            parser_type=parser.parser_type,
            raw_reference=source.current_url,
        )

        if not self._registry.has_document(document.content_hash):
            self._registry.record_document(
                document_id=document.document_id,
                source_id=source.source_id,
                source_url=document.source_url,
                collected_at=document.collected_at,
                content_hash=document.content_hash,
                title=document.title,
                author=document.author,
                parser_type=document.parser_type,
                published_at=document.published_at,
            )
            self._publisher.publish(document)

        fingerprinted = source.model_copy(
            update={
                "source_fingerprint": MigrationDetector.structure_signature(
                    sanitized.content_clean
                )
            }
        )
        self._registry.upsert_source(fingerprinted)

        self._health.record_success(
            fingerprinted,
            status_code=200,
            latency_ms=latency_ms,
            content_hash=document.content_hash,
            parser_type=document.parser_type,
        )

        self._detect_migration(source, document)
        return document

    def _detect_migration(self, source: SourceRecord, document: SourceDocument) -> None:
        """Raise a migration candidate if this crawl looks like a new home."""
        detector = MigrationDetector(self._registry, self._settings)
        for old in detector.candidate_urls(source.current_url):
            confidence = detector.assess(
                source.current_url, document.title, document.content_clean, old
            )
            if confidence >= self._settings.migration_confidence_threshold:
                self._migration.record_candidate(
                    old_source=old,
                    new_url=source.current_url,
                    confidence=confidence,
                    evidence=f"title={document.title!r}",
                )

    def _record_failure(
        self,
        source: SourceRecord,
        *,
        error_category: str,
        error_message: str,
    ) -> None:
        self._health.record_failure(
            source,
            error_category=error_category,
            error_message=error_message,
        )


__all__ = ["DarknetSourceCrawler"]