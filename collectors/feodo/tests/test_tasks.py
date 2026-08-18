from unittest.mock import patch

from collectors.feodo.tasks import TASK_NAME_PREFIX, collect_feodo


def test_task_name_uses_collector_prefix():
    assert collect_feodo.name == f"{TASK_NAME_PREFIX}.collect_feodo"


def test_task_is_registered_on_shared_celery_app():
    from processing.ingestion.celery_app import celery_app

    assert collect_feodo.name in celery_app.tasks


@patch("collectors.feodo.tasks.FeodoCollector")
def test_task_runs_collector_and_returns_count(collector_cls):
    collector_cls.return_value.run.return_value = 7
    assert collect_feodo.run() == 7
    collector_cls.return_value.run.assert_called_once_with()


@patch("collectors.feodo.tasks.FeodoCollector")
def test_task_passes_redis_deduplicator(collector_cls):
    collect_feodo.run()
    _, kwargs = collector_cls.call_args
    from collectors.darknet_paste.dedupe import RedisDeduplicator

    assert isinstance(kwargs["deduplicator"], RedisDeduplicator)


@patch("collectors.feodo.tasks.FeodoCollector")
def test_task_skips_when_disabled(collector_cls):
    with patch("collectors.feodo.tasks.FeodoSettings") as settings_cls:
        settings_cls.return_value.enabled = False
        assert collect_feodo.run() == 0
    collector_cls.assert_not_called()


@patch("collectors.feodo.tasks.FeodoCollector")
def test_task_isolates_collector_error(collector_cls):
    from collectors.feodo.errors import CollectorError

    collector_cls.return_value.name = "feodo_tracker"
    collector_cls.return_value.run.side_effect = CollectorError("feed down")
    assert collect_feodo.run() == 0