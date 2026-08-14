from collections import deque
from collections.abc import Iterable


class Frontier:
    """Manages the URLs that the collector should process.

    The frontier tracks pending URLs and prevents duplicates while keeping the
    collector independent of the network layer. It never bypasses the approved
    Tor route; routing is enforced by the fetcher.
    """

    def __init__(self, seeds: Iterable[str] | None = None) -> None:
        self._pending: deque[str] = deque()
        self._seen: set[str] = set()
        if seeds:
            for seed in seeds:
                self.add(seed)

    @property
    def pending_count(self) -> int:
        return len(self._pending)

    def add(self, url: str) -> bool:
        """Add a URL to the frontier.

        Returns ``True`` if the URL was newly enqueued, ``False`` if it was a
        duplicate.
        """
        if url in self._seen:
            return False
        self._seen.add(url)
        self._pending.append(url)
        return True

    def next(self) -> str | None:
        """Return the next URL to process, or ``None`` when empty."""
        if not self._pending:
            return None
        return self._pending.popleft()

    def add_many(self, urls: Iterable[str]) -> int:
        """Add several URLs, returning the number of newly added entries."""
        added = 0
        for url in urls:
            if self.add(url):
                added += 1
        return added

    def __repr__(self) -> str:
        return f"<Frontier pending={self._pending.__len__()} seen={len(self._seen)}>"


__all__ = ["Frontier"]