import hashlib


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


__all__ = ["Deduplicator", "content_hash"]