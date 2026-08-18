from unittest.mock import patch

from collectors.clearweb.tasks import TASK_NAME_PREFIX, collect_clearweb


def test_task_name_uses_collector_prefix():
    assert collect_clearweb.name == f"{TASK_NAME_PREFIX}.collect_clearweb"


def test_task_is_registered_on_shared_celery_app():
    from processing.ingestion.celery_app import celery_app

    assert collect_clearweb.name in celery_app.tasks


@patch("collectors.clearweb.tasks.ClearwebCollector")
def test_task_runs_collector_and_returns_count(collector_cls):
    collector_cls.return_value.run.return_value = 3
    assert collect_clearweb.run() == 3
    collector_cls.return_value.run.assert_called_once_with()


@patch("collectors.clearweb.tasks.ClearwebCollector")
def test_task_passes_redis_deduplicator(collector_cls):
    collect_clearweb.run()
    _, kwargs = collector_cls.call_args
    from collectors.darknet_paste.dedupe import RedisDeduplicator

    assert isinstance(kwargs["deduplicator"], RedisDeduplicator)


@patch("collectors.clearweb.tasks.ClearwebCollector")
def test_task_skips_when_disabled(collector_cls):
    with patch("collectors.clearweb.tasks.ClearwebSettings") as settings_cls:
        settings_cls.return_value.enabled = False
        assert collect_clearweb.run() == 0
    collector_cls.assert_not_called()


@patch("collectors.clearweb.tasks.ClearwebCollector")
def test_task_isolates_collector_error(collector_cls):
    from collectors.clearweb.errors import CollectorError

    collector_cls.return_value.name = "clearweb"
    collector_cls.return_value.run.side_effect = CollectorError("fetch failed")
    assert collect_clearweb.run() == 0