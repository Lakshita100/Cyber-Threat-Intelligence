"""CLI entry point for the Darknet Paste Sites collector.

Run with ``python -m collectors.darknet_paste``.
"""

import sys

import structlog

from .collector import DarknetPasteCollector
from .config import DarknetPasteSettings

logger = structlog.get_logger(__name__)


def _configure_utf8_stdio() -> None:
    """Force UTF-8 on stdout/stderr so log output cannot crash on Windows.

    structlog's default ``PrintLogger`` writes to the console code page
    (e.g. cp1252 on Windows), which raises ``UnicodeEncodeError`` when an
    error message contains characters outside that codec.
    """
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


def main() -> int:
    _configure_utf8_stdio()
    settings = DarknetPasteSettings()
    collector = DarknetPasteCollector(settings)
    count = collector.run()
    logger.info("darknet_paste_collect_run", processed=count)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())