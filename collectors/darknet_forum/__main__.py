"""CLI entry point for the Darknet Forum collector.

Example::

    python -m collectors.darknet_forum --dry-run

``--dry-run`` prints the number of events collected without requiring a live
ingestion queue; the collector still requires the Tor SOCKS5 proxy.
"""

import argparse

import structlog

from app.models.events import ObservationEvent

from .collector import DarknetForumCollector
from .config import DarknetForumSettings

structlog.configure(
    processors=[
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.ConsoleRenderer(),
    ]
)


class NullPublisher:
    """Stand-in publisher that discards events during dry runs."""

    def publish(self, event: ObservationEvent) -> None:
        return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the darknet forum collector")
    parser.add_argument("--dry-run", action="store_true", help="collect without publishing")
    args = parser.parse_args()

    settings = DarknetForumSettings(_env_file=None)
    collector = DarknetForumCollector(settings)
    if args.dry_run:
        collector.publisher = NullPublisher()  # type: ignore[assignment]
    count = collector.run()
    print(f"collected {count} events")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = ["main"]