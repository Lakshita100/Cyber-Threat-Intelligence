from celery import Celery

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
