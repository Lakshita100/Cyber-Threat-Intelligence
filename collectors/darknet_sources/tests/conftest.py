import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "backend"))

FIXTURES = Path(__file__).parent / "fixtures"

_TABLES = [
    "migration_candidates",
    "crawl_observations",
    "documents",
    "source_addresses",
    "sources",
]


@pytest.fixture
def fixture_content():
    """Load a fixture HTML file by name."""

    def _load(name: str) -> str:
        return (FIXTURES / name).read_text(encoding="utf-8")

    return _load


@pytest.fixture(scope="session")
def test_database_url() -> str:
    """DSN for the PostgreSQL registry tests.

    Override with ``DARKNET_SOURCES_TEST_DATABASE_URL``. The default resolves
    inside the docker network (worker/CI) where the compose PostgreSQL accepts
    the ``cti`` role. Tests are skipped, not failed, when the database is not
    reachable so host-side pytest runs stay green.
    """
    return os.environ.get(
        "DARKNET_SOURCES_TEST_DATABASE_URL",
        "postgresql://cti:cti@postgres:5432/cti",
    )


@pytest.fixture
def tmp_db(test_database_url: str):
    """Function-scoped clean registry database for each test.

    Truncates the registry tables so every test starts from an empty store
    without recreating connections. Skips when PostgreSQL is unreachable.
    """
    import psycopg

    try:
        with psycopg.connect(test_database_url, connect_timeout=4) as conn:
            from collectors.darknet_sources.registry.repository import init_schema

            init_schema(test_database_url)
            for table in _TABLES:
                conn.execute(f"TRUNCATE TABLE {table} CASCADE")
            conn.commit()
    except Exception as exc:  # noqa: BLE001 - any connectivity failure skips
        pytest.skip(
            f"PostgreSQL registry test database unreachable: {exc}"
        )
    return test_database_url


@pytest.fixture
def fake_transport():
    from collectors.darknet_sources.transport.tor import FakeTransport, FetchResult

    transport = FakeTransport()

    def _register(url: str, body: str, status: int = 200) -> None:
        transport.register(url, FetchResult(url=url, body=body, status_code=status))

    return transport, _register
