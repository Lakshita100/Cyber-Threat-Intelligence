"""Celery application and Beat schedule for the ingestion pipeline.

Registers Celery signals so that collector status in Redis is automatically
updated when a task starts, succeeds, or fails.  This bridges the gap between
the API container (which enqueues via ``send_task``) and the worker container
(where the task actually runs).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import redis
from celery import Celery
from celery.signals import task_failure, task_postrun, task_prerun

from collectors.clearweb.config import ClearwebSettings
from collectors.darknet_forum.config import DarknetForumSettings
from collectors.darknet_paste.config import DarknetPasteSettings
from collectors.darknet_sources.config import DarknetSourcesSettings
from collectors.darkweb.config import DarkwebSettings
from collectors.feodo.config import FeodoSettings
from collectors.otx.config import OtxSettings
from collectors.rss.config import RssSettings

from .config import IngestionSettings

settings = IngestionSettings()
source_settings = DarknetSourcesSettings()
forum_settings = DarknetForumSettings()
paste_settings = DarknetPasteSettings()
feodo_settings = FeodoSettings()
clearweb_settings = ClearwebSettings()
otx_settings = OtxSettings()
darkweb_settings = DarkwebSettings()
rss_settings = RssSettings()

celery_app = Celery(
    "cti",
    broker=settings.redis_url,
    backend=settings.redis_url,
    include=[
        "processing.ingestion.tasks",
        "processing.ingestion.pipeline",
        "processing.persistence.tasks",
        "collectors.darknet_sources.tasks",
        "collectors.darknet_paste.tasks",
        "collectors.darknet_forum.tasks",
        "collectors.feodo.tasks",
        "collectors.clearweb.tasks",
        "collectors.otx.tasks",
        "collectors.darkweb.tasks",
        "collectors.rss.tasks",
    ],
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    task_default_queue=settings.celery_queue,
    beat_schedule={
        "drain-ingestion-queue": {
            "task": "processing.ingestion.tasks.dispatch_ingestion_queue",
            "schedule": settings.poll_interval_seconds,
        },
        "darknet-discover-sources": {
            "task": "collectors.darknet_sources.tasks.discover_sources",
            "schedule": 3600.0,
        },
        "darknet-crawl-active-sources": {
            "task": "collectors.darknet_sources.tasks.crawl_active_sources",
            "schedule": source_settings.crawl_interval_seconds,
        },
        "darknet-health-check": {
            "task": "collectors.darknet_sources.tasks.health_check_active_sources",
            "schedule": 900.0,
        },
        "darknet-investigate-migration": {
            "task": "collectors.darknet_sources.tasks.investigate_migration",
            "schedule": 1800.0,
        },
        "darknet-paste-collect": {
            "task": "collectors.darknet_paste.tasks.collect_darknet_paste",
            "schedule": paste_settings.schedule_interval_seconds,
        },
        "feodo-collect": {
            "task": "collectors.feodo.tasks.collect_feodo",
            "schedule": feodo_settings.schedule_interval_seconds,
        },
        "clearweb-collect": {
            "task": "collectors.clearweb.tasks.collect_clearweb",
            "schedule": clearweb_settings.schedule_interval_seconds,
        },
        "otx-collect": {
            "task": "collectors.otx.tasks.collect_otx",
            "schedule": otx_settings.schedule_interval_seconds,
        },
        "darkweb-collect": {
            "task": "collectors.darkweb.tasks.collect_darkweb",
            "schedule": darkweb_settings.schedule_interval_seconds,
        },
        "darknet-forum-collect": {
            "task": "collectors.darknet_forum.tasks.collect_darknet_forum",
            "schedule": forum_settings.schedule_interval_seconds,
        },
        "rss-collect": {
            "task": "collectors.rss.tasks.collect_rss",
            "schedule": rss_settings.schedule_interval_seconds,
        },
    },
    timezone="UTC",
)


# ---------------------------------------------------------------------------
# Collector status tracking via Celery signals
# ---------------------------------------------------------------------------
# Map Celery task names to collector names for status updates.
_COLLECTOR_TASK_MAP: dict[str, str] = {
    "collectors.feodo.tasks.collect_feodo": "feodo",
    "collectors.otx.tasks.collect_otx": "otx",
    "collectors.rss.tasks.collect_rss": "rss",
    "collectors.clearweb.tasks.collect_clearweb": "clearweb",
    "collectors.darknet_paste.tasks.collect_darknet_paste": "darknet_paste",
    "collectors.darknet_forum.tasks.collect_darknet_forum": "darknet_forum",
    "collectors.darkweb.tasks.collect_darkweb": "darkweb",
}

_STATUS_KEY_PREFIX = "cti:collector:status:"


def _redis_client() -> redis.Redis:
    return redis.Redis(
        host=settings.redis_host,
        port=settings.redis_port,
        db=getattr(settings, "redis_db", 0),
        decode_responses=True,
        socket_connect_timeout=5,
        socket_timeout=5,
    )


def _update_status(collector_name: str, data: dict[str, object]) -> None:
    client = _redis_client()
    key = f"{_STATUS_KEY_PREFIX}{collector_name}"
    try:
        client.set(key, json.dumps(data, default=str), ex=3600)
    except redis.RedisError:
        pass
    finally:
        client.close()


@task_prerun.connect
def _on_task_prerun(sender: object, task_id: str, **kw: object) -> None:
    task_name = getattr(sender, "name", None) if sender else None
    if task_name and task_name in _COLLECTOR_TASK_MAP:
        collector = _COLLECTOR_TASK_MAP[task_name]
        _update_status(collector, {
            "collector": collector,
            "status": "running",
            "task_id": task_id,
            "started_at": datetime.now(UTC).isoformat(),
            "completed_at": None,
            "duration_seconds": None,
            "items_collected": None,
            "error": None,
        })


@task_postrun.connect
def _on_task_postrun(
    sender: object,
    task_id: str,
    retval: object = None,
    **kw: object,
) -> None:
    task_name = getattr(sender, "name", None) if sender else None
    if task_name and task_name in _COLLECTOR_TASK_MAP:
        collector = _COLLECTOR_TASK_MAP[task_name]
        now = datetime.now(UTC).isoformat()
        _update_status(collector, {
            "collector": collector,
            "status": "success",
            "task_id": task_id,
            "started_at": now,
            "completed_at": now,
            "duration_seconds": None,
            "items_collected": int(retval) if retval is not None else None,  # type: ignore[call-overload]
            "error": None,
        })


@task_failure.connect
def _on_task_failure(
    sender: object,
    task_id: str,
    exception: BaseException | None = None,
    **kw: object,
) -> None:
    task_name = getattr(sender, "name", None) if sender else None
    if task_name and task_name in _COLLECTOR_TASK_MAP:
        collector = _COLLECTOR_TASK_MAP[task_name]
        now = datetime.now(UTC).isoformat()
        _update_status(collector, {
            "collector": collector,
            "status": "error",
            "task_id": task_id,
            "started_at": now,
            "completed_at": now,
            "duration_seconds": None,
            "items_collected": None,
            "error": str(exception) if exception else "unknown error",
        })
