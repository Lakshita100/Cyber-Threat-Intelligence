import hashlib

import redis

from .errors import DedupeError


def content_hash(content: str) -> str:
    """Return the SHA-256 hex digest of normalized content."""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


class Deduplicator:
    """Prevents repeated processing of identical normalized content.

    An in-memory set of content hashes is used; identical content seen more
    than once is treated as a duplicate rather than a new intelligence event.
    """

    def __init__(self) -> None:
        self._seen: set[str] = set()

    def is_duplicate(self, content: str) -> bool:
        return content_hash(content) in self._seen

    def mark(self, content: str) -> None:
        self._seen.add(content_hash(content))

    def mark_hash(self, digest: str) -> None:
        self._seen.add(digest)


class RedisDeduplicator:
    """Content deduplication persisted in a Redis SET across collector runs.

    Re-running the collector (or running multiple collectors/workers) sees
    content published by earlier runs and skips it, so identical pastes do
    not produce duplicate downstream findings.
    """

    def __init__(
        self,
        settings,
        client: redis.Redis | None = None,
        key: str | None = None,
    ) -> None:
        self._key = key or settings.redis_dedup_key
        self._client = client or redis.Redis(
            host=settings.redis_host,
            port=settings.redis_port,
            decode_responses=True,
            socket_connect_timeout=settings.redis_connect_timeout_seconds,
            socket_timeout=settings.redis_timeout_seconds,
        )

    def is_duplicate(self, content: str) -> bool:
        try:
            return bool(self._client.sismember(self._key, content_hash(content)))
        except (redis.RedisError, OSError) as exc:
            raise DedupeError("failed to check dedup store") from exc

    def mark(self, content: str) -> None:
        try:
            self._client.sadd(self._key, content_hash(content))
        except (redis.RedisError, OSError) as exc:
            raise DedupeError("failed to write dedup store") from exc

    def mark_hash(self, digest: str) -> None:
        try:
            self._client.sadd(self._key, digest)
        except (redis.RedisError, OSError) as exc:
            raise DedupeError("failed to write dedup store") from exc


__all__ = ["Deduplicator", "RedisDeduplicator", "content_hash"]