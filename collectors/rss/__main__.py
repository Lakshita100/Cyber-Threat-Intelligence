"""CLI entry point for the RSS collector (manual / debugging runs)."""

import structlog

from .collector import RssCollector
from .config import RssSettings


def main() -> int:
    structlog.configure(
        processors=[
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.ConsoleRenderer(),
        ]
    )
    settings = RssSettings()
    collector = RssCollector(settings)
    events = collector.collect()
    print(f"RSS collector: {len(events)} events published")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())