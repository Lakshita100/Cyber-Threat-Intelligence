from unittest.mock import patch

from collectors.otx.tasks import TASK_NAME_PREFIX, collect_otx


def test_task_name_uses_collector_prefix():
    assert collect_otx.name == f"{TASK_NAME_PREFIX}.collect_otx"


def test_task_is_registered_on_shared_celery_app():
    from processing.ingestion.celery_app import celery_app

    assert collect_otx.name in celery_app.tasks


@patch("collectors.otx.tasks.OtxCollector")
def test_task_runs_collector_and_returns_count(collector_cls):
    collector_cls.return_value.run.return_value = 5
    with patch("collectors.otx.tasks.OtxSettings") as settings_cls:
        settings_cls.return_value.api_key = "test-key"
        assert collect_otx.run() == 5
    collector_cls.return_value.run.assert_called_once_with()


@patch("collectors.otx.tasks.OtxCollector")
def test_task_passes_redis_deduplicator(collector_cls):
    with patch("collectors.otx.tasks.OtxSettings") as settings_cls:
        settings_cls.return_value.api_key = "test-key"
        collect_otx.run()
    _, kwargs = collector_cls.call_args
    from collectors.darknet_paste.dedupe import RedisDeduplicator

    assert isinstance(kwargs["deduplicator"], RedisDeduplicator)


@patch("collectors.otx.tasks.OtxCollector")
def test_task_skips_without_api_key(collector_cls):
    with patch("collectors.otx.tasks.OtxSettings") as settings_cls:
        settings_cls.return_value.api_key = ""
        assert collect_otx.run() == 0
    collector_cls.assert_not_called()


@patch("collectors.otx.tasks.OtxCollector")
def test_task_skips_when_disabled(collector_cls):
    with patch("collectors.otx.tasks.OtxSettings") as settings_cls:
        settings_cls.return_value.enabled = False
        settings_cls.return_value.api_key = "test-key"
        assert collect_otx.run() == 0
    collector_cls.assert_not_called()


@patch("collectors.otx.tasks.OtxCollector")
def test_task_isolates_collector_error(collector_cls):
    from collectors.otx.errors import CollectorError

    collector_cls.return_value.name = "otx"
    collector_cls.return_value.run.side_effect = CollectorError("api down")
    with patch("collectors.otx.tasks.OtxSettings") as settings_cls:
        settings_cls.return_value.api_key = "test-key"
        assert collect_otx.run() == 0