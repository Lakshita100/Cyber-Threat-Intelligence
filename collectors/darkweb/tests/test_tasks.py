from unittest.mock import patch

from collectors.darkweb.tasks import TASK_NAME_PREFIX, collect_darkweb


def test_task_name_uses_collector_prefix():
    assert collect_darkweb.name == f"{TASK_NAME_PREFIX}.collect_darkweb"


def test_task_is_registered_on_shared_celery_app():
    from processing.ingestion.celery_app import celery_app

    assert collect_darkweb.name in celery_app.tasks


@patch("collectors.darkweb.tasks.DarkwebCollector")
def test_task_runs_collector_and_returns_count(collector_cls):
    collector_cls.return_value.run.return_value = 9
    with patch("collectors.darkweb.tasks.DarkwebSettings") as settings_cls:
        settings_cls.return_value.search_query = "test query"
        assert collect_darkweb.run() == 9
    collector_cls.return_value.run.assert_called_once_with()


@patch("collectors.darkweb.tasks.DarkwebCollector")
def test_task_skips_without_search_query(collector_cls):
    with patch("collectors.darkweb.tasks.DarkwebSettings") as settings_cls:
        settings_cls.return_value.search_query = ""
        assert collect_darkweb.run() == 0
    collector_cls.assert_not_called()


@patch("collectors.darkweb.tasks.DarkwebCollector")
def test_task_skips_when_disabled(collector_cls):
    with patch("collectors.darkweb.tasks.DarkwebSettings") as settings_cls:
        settings_cls.return_value.enabled = False
        settings_cls.return_value.search_query = "test query"
        assert collect_darkweb.run() == 0
    collector_cls.assert_not_called()


@patch("collectors.darkweb.tasks.DarkwebCollector")
def test_task_isolates_collector_error(collector_cls):
    from collectors.darkweb.errors import CollectorError

    collector_cls.return_value.name = "darkweb"
    collector_cls.return_value.run.side_effect = CollectorError("tor down")
    with patch("collectors.darkweb.tasks.DarkwebSettings") as settings_cls:
        settings_cls.return_value.search_query = "test query"
        assert collect_darkweb.run() == 0