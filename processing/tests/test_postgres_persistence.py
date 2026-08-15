import os

import psycopg
import pytest

from processing.persistence.postgres import PostgresWriter


def _test_dsn() -> str:
    return os.environ.get(
        "PERSISTENCE_TEST_DATABASE_URL",
        "postgresql://cti:cti@localhost:5432/cti",
    )


@pytest.fixture
def writer():
    writer = PostgresWriter(_test_dsn())
    try:
        writer.init_schema()
    except Exception as exc:  # noqa: BLE001 - any connectivity failure skips
        pytest.skip(f"PostgreSQL persistence test database unreachable: {exc}")
    with psycopg.connect(_test_dsn()) as conn:
        conn.execute("TRUNCATE TABLE findings CASCADE")
        conn.commit()
    return writer


def _processed(event_id: str, indicators: list[tuple[str, str]], **event_overrides) -> dict:
    return {
        "event": {
            "event_id": event_id,
            "source": {"name": "darknet_paste", "type": "darknet", "url": "http://x.invalid/"},
            "record": {"record_id": f"r-{event_id}", "content": "payload"},
            **event_overrides,
        },
        "findings": [
            {
                "indicator": {"type": itype, "value": ivalue, "defanged": True, "confidence": 0.9},
                "enrichment": {},
                "risk_score": 0.5,
                "severity": "medium",
            }
            for itype, ivalue in indicators
        ],
    }


def test_write_is_idempotent_for_same_event(writer):
    payload = _processed("evt-dup", [("ipv4", "45[.]84[.]107[.]174")])
    first = writer.write(payload)
    second = writer.write(payload)
    assert first == 1
    assert second == 0
    with psycopg.connect(_test_dsn()) as conn:
        count = conn.execute("SELECT count(*) FROM findings WHERE event_id = %s", ("evt-dup",)).fetchone()[0]
    assert count == 1


def test_write_returns_inserted_count_for_distinct_indicators(writer):
    payload = _processed("evt-multi", [("ipv4", "1[.]2[.]3[.]4"), ("cve", "CVE-2024-9999")])
    inserted = writer.write(payload)
    assert inserted == 2


def test_unique_index_enforced(writer):
    writer.write(_processed("evt-unique", [("ipv4", "5[.]6[.]7[.]8")]))
    with pytest.raises(psycopg.errors.UniqueViolation), psycopg.connect(_test_dsn()) as conn:
        conn.execute(
            "INSERT INTO findings (event_id, source_name, source_type, indicator_type, indicator_value) "
            "VALUES ('evt-unique', 'x', 'x', 'ipv4', '5[.]6[.]7[.]8')"
        )
        conn.commit()


def test_init_schema_dedupes_preexisting_duplicates(writer):
    with psycopg.connect(_test_dsn()) as conn:
        conn.execute("ALTER TABLE findings DROP CONSTRAINT IF EXISTS uq_findings_event_indicator")
        conn.execute("DROP INDEX IF EXISTS uq_findings_event_indicator")
        for i in range(3):
            conn.execute(
                "INSERT INTO findings (event_id, source_name, source_type, indicator_type, indicator_value) "
                "VALUES (%s, 'x', 'x', 'ipv4', '9[.]9[.]9[.]9')",
                (f"evt-legacy-{i}",),
            )
        conn.execute(
            "INSERT INTO findings (event_id, source_name, source_type, indicator_type, indicator_value) "
            "VALUES ('evt-legacy-0', 'x', 'x', 'ipv4', '9[.]9[.]9[.]9')"
        )
        conn.execute(
            "INSERT INTO findings (event_id, source_name, source_type, indicator_type, indicator_value) "
            "VALUES ('evt-legacy-1', 'x', 'x', 'ipv4', '9[.]9[.]9[.]9')"
        )
        conn.commit()

    writer.init_schema()

    with psycopg.connect(_test_dsn()) as conn:
        count = conn.execute(
            "SELECT count(*) FROM findings WHERE indicator_value = %s", ("9[.]9[.]9[.]9",)
        ).fetchone()[0]
        index = conn.execute(
            "SELECT count(*) FROM pg_indexes WHERE indexname = 'uq_findings_event_indicator'"
        ).fetchone()[0]
    assert count == 3
    assert index == 1