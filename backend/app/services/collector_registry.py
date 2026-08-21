"""Collector run registry: maps collector names to Celery tasks.

Provides a single source of truth for which collectors are available,
whether they have executable Celery tasks, and how to invoke them.
"""

from __future__ import annotations

from typing import Any

import redis
import structlog

from app.core.config import settings

logger = structlog.get_logger(__name__)

_LOCK_TTL_SECONDS = 600  # 10 minutes — safety against crashed workers
_STATUS_KEY_PREFIX = "cti:collector:status:"


class CollectorEntry:
    """Metadata for one collector."""

    __slots__ = ("celery_name", "enabled", "name", "settings_loader", "task_name")

    def __init__(
        self,
        name: str,
        task_name: str,
        celery_name: str,
        settings_loader: Any,
        enabled: bool = True,
    ) -> None:
        self.name = name
        self.task_name = task_name
        self.celery_name = celery_name
        self.settings_loader = settings_loader
        self.enabled = enabled


def _load_collectors() -> list[CollectorEntry]:
    """Build the registry from live settings (no hard-coded booleans)."""
    entries: list[CollectorEntry] = []

    def _add(name: str, task: str, loader: Any, extra_enabled: bool = True) -> None:
        try:
            s = loader()
            is_enabled = getattr(s, "enabled", False) and extra_enabled
            entries.append(
                CollectorEntry(name=name, task_name=task, celery_name=task, settings_loader=loader, enabled=is_enabled)
            )
        except Exception:  # noqa: BLE001 — settings load must not break registry
            logger.warning("collector_registry_skip", name=name, reason="settings_load_failed")

    from collectors.clearweb.config import ClearwebSettings
    from collectors.darknet_forum.config import DarknetForumSettings
    from collectors.darknet_paste.config import DarknetPasteSettings
    from collectors.darkweb.config import DarkwebSettings
    from collectors.feodo.config import FeodoSettings
    from collectors.otx.config import OtxSettings
    from collectors.rss.config import RssSettings

    _add("feodo", "collectors.feodo.tasks.collect_feodo", FeodoSettings)
    _add("otx", "collectors.otx.tasks.collect_otx", OtxSettings)
    _add("rss", "collectors.rss.tasks.collect_rss", RssSettings)
    _add("clearweb", "collectors.clearweb.tasks.collect_clearweb", ClearwebSettings)
    _add(
        "darknet_paste",
        "collectors.darknet_paste.tasks.collect_darknet_paste",
        DarknetPasteSettings,
        extra_enabled=True,
    )
    _add(
        "darknet_forum",
        "collectors.darknet_forum.tasks.collect_darknet_forum",
        DarknetForumSettings,
    )
    _add(
        "darkweb",
        "collectors.darkweb.tasks.collect_darkweb",
        DarkwebSettings,
    )

    return entries


def get_collectors() -> list[CollectorEntry]:
    """Return all registered collectors."""
    return _load_collectors()


def get_collector(name: str) -> CollectorEntry | None:
    """Look up a single collector by name."""
    for c in _load_collectors():
        if c.name == name:
            return c
    return None


def _redis_client() -> redis.Redis:
    return redis.Redis(
        host=settings.redis_host,
        port=settings.redis_port,
        db=settings.redis_db if hasattr(settings, "redis_db") else 0,
        decode_responses=True,
        socket_connect_timeout=5,
        socket_timeout=5,
    )


def acquire_run_lock(collector_name: str) -> str | None:
    """Try to acquire a short-lived Redis lock for a collector run.

    Returns a lock token on success, None if already running.
    """
    client = _redis_client()
    key = f"cti:collector:lock:{collector_name}"
    import uuid

    token = uuid.uuid4().hex
    try:
        acquired = client.set(key, token, nx=True, ex=_LOCK_TTL_SECONDS)
    except redis.RedisError:
        logger.warning("collector_lock_redis_error", collector=collector_name)
        return None
    else:
        return token if acquired else None
    finally:
        client.close()


def release_run_lock(collector_name: str, token: str) -> None:
    """Release a previously acquired lock (only if we still own it)."""
    client = _redis_client()
    key = f"cti:collector:lock:{collector_name}"
    try:
        # Atomic compare-and-delete
        script = """
        if redis.call("get", KEYS[1]) == ARGV[1] then
            return redis.call("del", KEYS[1])
        else
            return 0
        end
        """
        client.eval(script, 1, key, token)
    except redis.RedisError:
        logger.warning("collector_unlock_redis_error", collector=collector_name)
    finally:
        client.close()


def set_collector_status(collector_name: str, status: dict[str, Any]) -> None:
    """Write collector run status to Redis."""
    import json

    client = _redis_client()
    key = f"{_STATUS_KEY_PREFIX}{collector_name}"
    try:
        client.set(key, json.dumps(status, default=str), ex=3600)
    except redis.RedisError:
        logger.warning("collector_status_write_error", collector=collector_name)
    finally:
        client.close()


def get_collector_status(collector_name: str) -> dict[str, Any] | None:
    """Read collector run status from Redis."""
    import json

    client = _redis_client()
    key = f"{_STATUS_KEY_PREFIX}{collector_name}"
    try:
        raw = client.get(key)
    except (redis.RedisError, json.JSONDecodeError):
        return None
    else:
        return json.loads(raw) if raw else None
    finally:
        client.close()


def get_all_collector_statuses() -> dict[str, dict[str, Any]]:
    """Read all collector statuses from Redis."""
    import contextlib
    import json

    client = _redis_client()
    statuses: dict[str, dict[str, Any]] = {}
    try:
        pattern = f"{_STATUS_KEY_PREFIX}*"
        for key in client.scan_iter(match=pattern, count=20):
            name = key.replace(_STATUS_KEY_PREFIX, "")
            raw = client.get(key)
            if raw:
                with contextlib.suppress(json.JSONDecodeError):
                    statuses[name] = json.loads(raw)
    except redis.RedisError:
        pass
    finally:
        client.close()
    return statuses


__all__ = [
    "CollectorEntry",
    "acquire_run_lock",
    "get_all_collector_statuses",
    "get_collector",
    "get_collector_status",
    "get_collectors",
    "release_run_lock",
    "set_collector_status",
]
