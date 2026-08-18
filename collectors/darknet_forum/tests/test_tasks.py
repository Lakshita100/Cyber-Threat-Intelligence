from unittest.mock import patch

from collectors.darknet_forum.tasks import TASK_NAME_PREFIX, collect_darknet_forum


def test_task_name_uses_collector_prefix():
    assert collect_darknet_forum.name == f"{TASK_NAME_PREFIX}.collect_darknet_forum"


def test_task_is_registered_on_shared_celery_app():
    from processing.ingestion.celery_app import celery_app

    assert collect_darknet_forum.name in celery_app.tasks


@patch("collectors.darknet_forum.tasks.DarknetForumCollector")
def test_task_runs_collector_and_returns_count(collector_cls):
    collector_cls.return_value.run.return_value = 5
    collector_cls.return_value.name = "darknet_forum"
    assert collect_darknet_forum.run() == 5
    collector_cls.return_value.run.assert_called_once_with()


@patch("collectors.darknet_forum.tasks.DarknetForumCollector")
def test_task_skips_when_disabled(collector_cls):
    with patch("collectors.darknet_forum.tasks.DarknetForumSettings") as settings_cls:
        settings_cls.return_value.enabled = False
        assert collect_darknet_forum.run() == 0
    collector_cls.assert_not_called()


@patch("collectors.darknet_forum.tasks.DarknetForumCollector")
def test_task_isolates_collector_error(collector_cls):
    from collectors.darknet_forum.errors import CollectorError

    collector_cls.return_value.name = "darknet_forum"
    collector_cls.return_value.run.side_effect = CollectorError("tor down")
    assert collect_darknet_forum.run() == 0