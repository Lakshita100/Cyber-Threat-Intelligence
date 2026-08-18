"""CLI entry point for the Dark Web Search collector.

Run with ``python -m collectors.darkweb``.
"""

import sys

import structlog

from .collector import DarkwebCollector
from .config import DarkwebSettings

logger = structlog.get_logger(__name__)


def _configure_utf8_stdio() -> None:
    """Force UTF-8 on stdout/stderr so log output cannot crash on Windows."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


def main() -> int:
    _configure_utf8_stdio()
    settings = DarkwebSettings()
    collector = DarkwebCollector(settings)
    count = collector.run()
    logger.info("darkweb_collect_run", processed=count)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())