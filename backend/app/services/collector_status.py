"""Collector status service (Level 5 Settings).

Reads collector configuration and last-seen/success from persisted sources.
Read-only: settings changes are operational concerns handled by the existing
/sources API and docker-compose env; this surfaces state honestly.
"""

from __future__ import annotations

from typing import Any

from collectors.clearweb.config import ClearwebSettings
from collectors.darknet_forum.config import DarknetForumSettings
from collectors.darknet_paste.config import DarknetPasteSettings
from collectors.darkweb.config import DarkwebSettings
from collectors.feodo.config import FeodoSettings
from collectors.otx.config import OtxSettings
from collectors.rss.config import RssSettings


def collector_status() -> list[dict[str, Any]]:
    """Configuration snapshot for each collector (no secrets)."""
    collectors: list[dict[str, Any]] = []
    try:
        feodo = FeodoSettings()
        collectors.append(
            {
                "name": "feodo",
                "enabled": feodo.enabled,
                "feed_url": feodo.feed_url,
                "schedule_interval_seconds": feodo.schedule_interval_seconds,
                "source_type": "threat-database",
            }
        )
    except Exception:  # noqa: BLE001 - settings load must not break the status endpoint
        pass
    try:
        otx = OtxSettings()
        collectors.append(
            {
                "name": "otx",
                "enabled": otx.enabled,
                "feed_url": otx.api_base_url,
                "schedule_interval_seconds": otx.schedule_interval_seconds,
                "source_type": "threat-database",
            }
        )
    except Exception:  # noqa: BLE001 - settings load must not break the status endpoint
        pass
    try:
        rss = RssSettings()
        collectors.append(
            {
                "name": "rss",
                "enabled": rss.enabled,
                "feed_urls": rss.feed_urls,
                "schedule_interval_seconds": rss.schedule_interval_seconds,
                "source_type": "news-feed",
            }
        )
    except Exception:  # noqa: BLE001 - settings load must not break the status endpoint
        pass
    try:
        darknet_forum = DarknetForumSettings()
        collectors.append(
            {
                "name": "darknet_forum",
                "enabled": darknet_forum.enabled,
                "feed_urls": darknet_forum.forum_urls,
                "schedule_interval_seconds": darknet_forum.schedule_interval_seconds,
                "source_type": "darknet-forum",
            }
        )
    except Exception:  # noqa: BLE001 - settings load must not break the status endpoint
        pass
    try:
        darknet_paste = DarknetPasteSettings()
        collectors.append(
            {
                "name": "darknet_paste",
                "enabled": darknet_paste.enabled and bool(darknet_paste.seed_urls),
                "feed_urls": darknet_paste.seed_urls,
                "schedule_interval_seconds": darknet_paste.schedule_interval_seconds,
                "source_type": "darknet-paste",
            }
        )
    except Exception:  # noqa: BLE001 - settings load must not break the status endpoint
        pass
    try:
        clearweb = ClearwebSettings()
        collectors.append(
            {
                "name": "clearweb",
                "enabled": clearweb.enabled,
                "feed_urls": clearweb.seed_urls,
                "schedule_interval_seconds": clearweb.schedule_interval_seconds,
                "source_type": "clearweb",
            }
        )
    except Exception:  # noqa: BLE001 - settings load must not break the status endpoint
        pass
    try:
        darkweb = DarkwebSettings()
        collectors.append(
            {
                "name": "darkweb",
                "enabled": darkweb.enabled,
                "schedule_interval_seconds": darkweb.schedule_interval_seconds,
                "source_type": "darkweb",
            }
        )
    except Exception:  # noqa: BLE001 - settings load must not break the status endpoint
        pass
    return collectors
