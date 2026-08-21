"""Tests for the collector run API endpoints."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient


def _client() -> TestClient:
    from app.main import app
    return TestClient(app)


class TestRunCollector:
    """POST /collectors/{name}/run"""

    def test_run_known_collector(self) -> None:
        mock_result = MagicMock()
        mock_result.collector = "feodo"
        mock_result.status = "queued"
        mock_result.task_id = "task-abc-123"
        mock_result.message = "Queued."
        with patch("app.api.collectors._enqueue_collector", return_value=mock_result) as mock_fn:
            resp = _client().post("/collectors/feodo/run")
        assert resp.status_code == 200
        data = resp.json()
        assert data["collector"] == "feodo"
        assert data["status"] == "queued"
        assert data["task_id"] == "task-abc-123"
        mock_fn.assert_called_once_with("feodo")

    def test_run_unknown_collector(self) -> None:
        mock_result = MagicMock()
        mock_result.collector = "nonexistent"
        mock_result.status = "not_supported"
        mock_result.task_id = None
        mock_result.message = "not implemented"
        with patch("app.api.collectors._enqueue_collector", return_value=mock_result):
            resp = _client().post("/collectors/nonexistent/run")
        assert resp.status_code == 200
        assert resp.json()["status"] == "not_supported"

    def test_run_disabled_collector(self) -> None:
        mock_result = MagicMock()
        mock_result.collector = "otx"
        mock_result.status = "not_enabled"
        mock_result.task_id = None
        mock_result.message = "disabled"
        with patch("app.api.collectors._enqueue_collector", return_value=mock_result):
            resp = _client().post("/collectors/otx/run")
        assert resp.status_code == 200
        assert resp.json()["status"] == "not_enabled"


class TestRunAllCollectors:
    """POST /collectors/run-all"""

    def test_run_all_queues_enabled(self) -> None:
        from app.api.collectors import CollectorRunResult

        mock_collectors = [MagicMock(name="feodo"), MagicMock(name="otx")]
        mock_results = [
            CollectorRunResult(collector="feodo", status="queued", task_id="t1", message="Ok"),
            CollectorRunResult(collector="otx", status="queued", task_id="t2", message="Ok"),
        ]
        with (
            patch("app.api.collectors.get_collectors", return_value=mock_collectors),
            patch("app.api.collectors._enqueue_collector", side_effect=mock_results),
        ):
            resp = _client().post("/collectors/run-all")
        assert resp.status_code == 200
        data = resp.json()
        assert data["queued"] == 2
        assert data["skipped"] == 0

    def test_run_all_skips_disabled(self) -> None:
        from app.api.collectors import CollectorRunResult

        mock_collectors = [MagicMock(name="feodo"), MagicMock(name="otx")]
        mock_results = [
            CollectorRunResult(collector="feodo", status="queued", task_id="t1", message="Ok"),
            CollectorRunResult(collector="otx", status="not_enabled", task_id=None, message="Disabled"),
        ]
        with (
            patch("app.api.collectors.get_collectors", return_value=mock_collectors),
            patch("app.api.collectors._enqueue_collector", side_effect=mock_results),
        ):
            resp = _client().post("/collectors/run-all")
        assert resp.status_code == 200
        data = resp.json()
        assert data["queued"] == 1
        assert data["skipped"] == 1

    def test_run_all_partial_failure(self) -> None:
        from app.api.collectors import CollectorRunResult

        mock_collectors = [MagicMock(name="feodo"), MagicMock(name="otx")]
        mock_results = [
            CollectorRunResult(collector="feodo", status="queued", task_id="t1", message="Ok"),
            CollectorRunResult(collector="otx", status="error", task_id=None, message="fail"),
        ]
        with (
            patch("app.api.collectors.get_collectors", return_value=mock_collectors),
            patch("app.api.collectors._enqueue_collector", side_effect=mock_results),
        ):
            resp = _client().post("/collectors/run-all")
        assert resp.status_code == 200
        data = resp.json()
        assert data["queued"] == 1
        assert data["failed"] == 1


class TestCollectorStatus:
    """GET /collectors/status"""

    def test_status_returns_all_collectors(self) -> None:
        mock_entry = MagicMock()
        mock_entry.name = "feodo"
        mock_entry.enabled = True
        mock_entry.task_name = "collectors.feodo.tasks.collect_feodo"
        mock_settings = MagicMock()
        mock_settings.schedule_interval_seconds = 3600
        mock_settings.source_type = "threat-database"
        mock_settings.feed_url = "https://example.com/feodo"
        mock_entry.settings_loader.return_value = mock_settings

        with (
            patch("app.api.collectors.get_collectors", return_value=[mock_entry]),
            patch("app.api.collectors.get_all_collector_statuses", return_value={
                "feodo": {"status": "success", "started_at": "2026-08-21T10:00:00Z",
                           "duration_seconds": 15.0, "items_collected": 42},
            }),
        ):
            resp = _client().get("/collectors/status")
        assert resp.status_code == 200
        data = resp.json()
        assert len(data["collectors"]) == 1
        c = data["collectors"][0]
        assert c["name"] == "feodo"
        assert c["status"] == "success"
        assert c["items_collected"] == 42

    def test_status_shows_idle_when_no_run(self) -> None:
        mock_entry = MagicMock()
        mock_entry.name = "feodo"
        mock_entry.enabled = True
        mock_entry.task_name = "collectors.feodo.tasks.collect_feodo"
        mock_settings = MagicMock()
        mock_settings.schedule_interval_seconds = 3600
        mock_settings.source_type = "threat-database"
        mock_settings.feed_url = None
        mock_entry.settings_loader.return_value = mock_settings

        with (
            patch("app.api.collectors.get_collectors", return_value=[mock_entry]),
            patch("app.api.collectors.get_all_collector_statuses", return_value={}),
        ):
            resp = _client().get("/collectors/status")
        assert resp.status_code == 200
        c = resp.json()["collectors"][0]
        assert c["status"] == "idle"


class TestSingleCollectorStatus:
    """GET /collectors/{name}/status"""

    def test_single_status_found(self) -> None:
        mock_entry = MagicMock()
        mock_entry.name = "feodo"
        mock_entry.enabled = True
        mock_entry.task_name = "collectors.feodo.tasks.collect_feodo"
        mock_settings = MagicMock()
        mock_settings.schedule_interval_seconds = 3600
        mock_settings.source_type = "threat-database"
        mock_settings.feed_url = None
        mock_entry.settings_loader.return_value = mock_settings

        with (
            patch("app.api.collectors.get_collector", return_value=mock_entry),
            patch("app.api.collectors.get_collector_status", return_value={"status": "running", "task_id": "t-123"}),
        ):
            resp = _client().get("/collectors/feodo/status")
        assert resp.status_code == 200
        data = resp.json()
        assert data["name"] == "feodo"
        assert data["status"] == "running"

    def test_single_status_not_found(self) -> None:
        with patch("app.api.collectors.get_collector", return_value=None):
            resp = _client().get("/collectors/nonexistent/status")
        assert resp.status_code == 404


class TestEnqueueCollector:
    """Unit tests for _enqueue_collector helper."""

    def test_unknown_collector(self) -> None:
        from app.api.collectors import _enqueue_collector
        with patch("app.api.collectors.get_collector", return_value=None):
            result = _enqueue_collector("nonexistent")
        assert result.status == "not_supported"

    def test_disabled_collector(self) -> None:
        from app.api.collectors import _enqueue_collector
        with patch("app.api.collectors.get_collector") as mock_get:
            mock_get.return_value = MagicMock(enabled=False)
            result = _enqueue_collector("feodo")
        assert result.status == "not_enabled"

    def test_enqueue_success(self) -> None:
        from app.api.collectors import _enqueue_collector
        with (
            patch("app.api.collectors.get_collector") as mock_get,
            patch("app.api.collectors.acquire_run_lock", return_value="token-abc"),
            patch("app.api.collectors.release_run_lock"),
            patch("app.api.collectors.set_collector_status"),
            patch("processing.ingestion.celery_app.celery_app") as mock_celery,
        ):
            mock_get.return_value = MagicMock(enabled=True, celery_name="collectors.feodo.tasks.collect_feodo")
            mock_celery.send_task.return_value = MagicMock(id="task-123")
            result = _enqueue_collector("feodo")
        assert result.status == "queued"
        assert result.task_id == "task-123"

    def test_already_running(self) -> None:
        from app.api.collectors import _enqueue_collector
        with (
            patch("app.api.collectors.get_collector") as mock_get,
            patch("app.api.collectors.acquire_run_lock", return_value=None),
            patch("app.api.collectors.get_collector_status", return_value={"task_id": "existing-task"}),
        ):
            mock_get.return_value = MagicMock(enabled=True)
            result = _enqueue_collector("feodo")
        assert result.status == "already_running"
