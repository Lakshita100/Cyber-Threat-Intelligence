"""Source health lifecycle: ACTIVE -> DEGRADED -> OFFLINE and recovery.

Success resets a source toward ACTIVE; consecutive failures push it down
through DEGRADED to OFFLINE. Thresholds come from configuration, never
constants. Records every observation for history.
"""

from ..config import DarknetSourcesSettings
from ..models.registry import SourceRecord, SourceStatus
from ..registry.repository import SourceRegistry


class SourceHealth:
    """Updates source status based on structured crawl outcomes."""

    def __init__(
        self, registry: SourceRegistry, settings: DarknetSourcesSettings
    ) -> None:
        self._registry = registry
        self._settings = settings

    def record_success(
        self,
        source: SourceRecord,
        *,
        status_code: int | None = None,
        latency_ms: int | None = None,
        content_hash: str = "",
        parser_type: str = "generic_paste",
    ) -> SourceRecord:
        now = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)

        # a single success resets the failure streak; status returns to ACTIVE
        self._registry.record_observation(
            source_id=source.source_id,
            success=True,
            crawled_at=now,
            status_code=status_code,
            latency_ms=latency_ms,
            content_hash=content_hash,
            parser_type=parser_type,
        )
        updated = source.model_copy(
            update={
                "consecutive_failures": 0,
                "last_success": now,
                "last_seen": now,
                "status": SourceStatus.ACTIVE,
                "last_error": "",
            }
        )
        return self._registry.upsert_source(updated)

    def record_failure(
        self,
        source: SourceRecord,
        *,
        error_category: str = "",
        error_message: str = "",
        status_code: int | None = None,
        latency_ms: int | None = None,
    ) -> SourceRecord:
        now = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)

        self._registry.record_observation(
            source_id=source.source_id,
            success=False,
            crawled_at=now,
            status_code=status_code,
            latency_ms=latency_ms,
            error_category=error_category,
            error_message=error_message,
        )

        consecutive = source.consecutive_failures + 1
        failure_count = source.failure_count + 1
        status = source.status

        if consecutive >= self._settings.offline_after_failures:
            status = SourceStatus.OFFLINE
        elif consecutive >= self._settings.degrade_after_failures:
            status = SourceStatus.DEGRADED

        updated = source.model_copy(
            update={
                "consecutive_failures": consecutive,
                "failure_count": failure_count,
                "last_failure": now,
                "last_seen": now,
                "last_error": error_message,
                "status": status,
            }
        )
        return self._registry.upsert_source(updated)

    def status_summary(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for status, sources in self._registry.sources_by_status().items():
            counts[status.value] = len(sources)
        return counts


__all__ = ["SourceHealth"]