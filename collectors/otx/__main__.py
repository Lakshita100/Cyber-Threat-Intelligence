"""CLI entry point for the AlienVault OTX collector.

Run with ``python -m collectors.otx``.
"""

import sys

import structlog

from .collector import OtxCollector
from .config import OtxSettings

logger = structlog.get_logger(__name__)


def _configure_utf8_stdio() -> None:
    """Force UTF-8 on stdout/stderr so log output cannot crash on Windows."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


def main() -> int:
    _configure_utf8_stdio()
    settings = OtxSettings()
    collector = OtxCollector(settings)
    count = collector.run()
    logger.info("otx_collect_run", processed=count)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())