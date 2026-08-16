"""CLI entry point for the Generic Clear Web Collector.

Run with ``python -m collectors.clearweb``.
"""

import sys

import structlog

from .collector import ClearwebCollector
from .config import ClearwebSettings

logger = structlog.get_logger(__name__)


def _configure_utf8_stdio() -> None:
    """Force UTF-8 on stdout/stderr so log output cannot crash on Windows."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


def main() -> int:
    _configure_utf8_stdio()
    settings = ClearwebSettings()
    collector = ClearwebCollector(settings)
    count = collector.run()
    logger.info("clearweb_collect_run", processed=count)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
