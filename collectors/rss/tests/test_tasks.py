from unittest.mock import patch

from collectors.rss.tasks import TASK_NAME_PREFIX, collect_rss


def test_task_name_uses_collector_prefix():
    assert collect_rss.name == f"{TASK_NAME_PREFIX}.collect_rss"


def test_task_is_registered_on_shared_celery_app():
    from processing.ingestion.celery_app import celery_app

    assert collect_rss.name in celery_app.tasks


@patch("collectors.rss.tasks.RssCollector")
def test_task_runs_collector_and_returns_count(collector_cls):
    collector_cls.return_value.run.return_value = 6
    assert collect_rss.run() == 6
    collector_cls.return_value.run.assert_called_once_with()


@patch("collectors.rss.tasks.RssCollector")
def test_task_passes_redis_deduplicator(collector_cls):
    collect_rss.run()
    _, kwargs = collector_cls.call_args
    from collectors.darknet_paste.dedupe import RedisDeduplicator

    assert isinstance(kwargs["deduplicator"], RedisDeduplicator)


@patch("collectors.rss.tasks.RssCollector")
def test_task_skips_when_disabled(collector_cls):
    with patch("collectors.rss.tasks.RssSettings") as settings_cls:
        settings_cls.return_value.enabled = False
        assert collect_rss.run() == 0
    collector_cls.assert_not_called()


@patch("collectors.rss.tasks.RssCollector")
def test_task_isolates_collector_error(collector_cls):
    from collectors.rss.errors import CollectorError

    collector_cls.return_value.name = "rss"
    collector_cls.return_value.run.side_effect = CollectorError("feed down")
    assert collect_rss.run() == 0