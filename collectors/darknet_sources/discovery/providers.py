"""Pluggable source discovery providers.

Discovery proposes candidates but NEVER auto-activates them. Candidates must
pass validation and be explicitly activated. Providers are configured by
name so no provider and no URL is hard-coded.
"""

from abc import ABC, abstractmethod

from ..config import DarknetSourcesSettings
from ..models.registry import SourceCandidate


class DiscoveryProvider(ABC):
    """Contract for a provider that proposes candidate sources."""

    name: str

    @abstractmethod
    def discover(self) -> list[SourceCandidate]:
        raise NotImplementedError


class ConfiguredSeedProvider(DiscoveryProvider):
    """Yields candidates from configured ``seed_urls``."""

    name = "configured"

    def __init__(self, settings: DarknetSourcesSettings) -> None:
        self._settings = settings

    def discover(self) -> list[SourceCandidate]:
        candidates: list[SourceCandidate] = []
        for i, url in enumerate(self._settings.seed_urls):
            candidates.append(
                SourceCandidate(
                    candidate_id=f"cfg-{i}",
                    candidate_url=url,
                    normalized_url=url,
                    discovery_method=self.name,
                    discovered_at=self._now(),
                    discovery_confidence=0.8,
                    parser_type_hint="generic_paste",
                )
            )
        return candidates

    @staticmethod
    def _now():
        from datetime import datetime, timezone

        return datetime.now(timezone.utc)


class SeedFileProvider(DiscoveryProvider):
    """Yields candidates from a newline-delimited seed file.

    Blank lines and ``#`` comment lines are ignored. Missing file is not an
    error; it simply produces no candidates.
    """

    name = "seed_file"

    def __init__(self, settings: DarknetSourcesSettings) -> None:
        self._settings = settings

    def discover(self) -> list[SourceCandidate]:
        path = self._settings.seed_file_path
        candidates: list[SourceCandidate] = []
        if not path:
            return candidates
        try:
            with open(path, "r", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    candidates.append(
                        SourceCandidate(
                            candidate_id=f"file-{len(candidates)}",
                            candidate_url=line,
                            normalized_url=line,
                            discovery_method=self.name,
                            discovered_at=self._now(),
                            discovery_confidence=0.6,
                            parser_type_hint="generic_paste",
                        )
                    )
        except FileNotFoundError:
            return candidates
        return candidates

    @staticmethod
    def _now():
        from datetime import datetime, timezone

        return datetime.now(timezone.utc)


class IndexProvider(DiscoveryProvider):
    """Reserved for approved third-party indexes.

    Not wired to any live service; kept as a documented seam so approved
    public indexes can be added without changing the crawl pipeline.
    """

    name = "index"

    def __init__(self, settings: DarknetSourcesSettings) -> None:
        self._settings = settings

    def discover(self) -> list[SourceCandidate]:
        return []


class DiscoveryService:
    """Runs enabled discovery providers by configured name."""

    def __init__(self, settings: DarknetSourcesSettings) -> None:
        self._settings = settings
        providers: dict[str, DiscoveryProvider] = {
            "configured": ConfiguredSeedProvider(settings),
            "seed_file": SeedFileProvider(settings),
            "index": IndexProvider(settings),
        }
        self._providers = {
            name: providers[name]
            for name in settings.enabled_discovery_providers
            if name in providers
        }

    def discover(self) -> list[SourceCandidate]:
        candidates: list[SourceCandidate] = []
        seen: set[str] = set()
        for provider in self._providers.values():
            for candidate in provider.discover():
                if candidate.normalized_url in seen:
                    continue
                seen.add(candidate.normalized_url)
                candidates.append(candidate)
        return candidates


__all__ = [
    "ConfiguredSeedProvider",
    "DiscoveryProvider",
    "DiscoveryService",
    "IndexProvider",
    "SeedFileProvider",
]