"""TASK 18: end-to-end sharing E2E across the platform surface.

Runs the honest subset of the full sharing chain without the live stack:
collector (fixture content) -> ``process_event`` pipeline -> findings rows
-> STIX 2.1 export -> TAXII 2.1 server -> external ``taxii2-client`` SDK.

The only stubbed boundary is the findings *store*: processed findings are
served to the STIX/TAXII layer through a repository whose rows come from a
real ``process_event`` run instead of PostgreSQL. Every other layer is the
real implementation. The live-collector/PostgreSQL/Neo4j tail of the chain
is covered by the docker compose stack (see docs/17-SHARING-STIX-TAXII.md).
"""

import json
import threading
import time
from pathlib import Path

import pytest
import uvicorn
from taxii2client import v21 as t21

from app.models.events import ObservationEvent
from app.sharing import taxii_server
from app.sharing.config import settings as default_settings
from processing.ingestion.pipeline import process_event

FIXTURE_DIR = Path(__file__).parent.parent.parent / "collectors"


def _collect_feodo_event() -> ObservationEvent:
    from collectors.darknet_paste.dedupe import Deduplicator
    from collectors.feodo.collector import FeodoCollector
    from collectors.feodo.config import FeodoSettings

    class Capture:
        def __init__(self) -> None:
            self.events: list[ObservationEvent] = []

        def publish(self, event: ObservationEvent) -> None:
            self.events.append(event)

    record = {
        "ip_address": "185.130.5.66",
        "port": 443,
        "status": "online",
        "hostname": "c2.example.com",
        "malware": "QakBot",
        "as_name": "Example-AS",
        "as_number": 64512,
        "first_seen": "2026-08-01 12:00:00",
    }
    publisher = Capture()
    collector = FeodoCollector(
        FeodoSettings(_env_file=None),
        deduplicator=Deduplicator(),
        publisher=publisher,
    )
    collector.fetch_feed = lambda: [record]
    events = collector.collect()
    assert len(events) == 1
    return events[0]


def _run_pipeline(event: ObservationEvent) -> dict:
    result = json.loads(process_event.run(event.model_dump_json()))
    assert result["findings"], "pipeline must produce findings"
    return result


def _rows_from_processed(result: dict) -> list[dict]:
    """Convert processed findings into the row shape the repo returns."""
    rows = []
    for finding in result["findings"]:
        indicator = finding["indicator"]
        rows.append(
            {
                "event_id": result["event"]["event_id"],
                "source_name": result["event"]["source"]["name"],
                "source_type": result["event"]["source"]["type"],
                "source_url": result["event"]["source"].get("url"),
                "record_id": finding.get("record_id"),
                "indicator_type": indicator["type"],
                "indicator_value": indicator["value"],
                "defanged": indicator["defanged"],
                "confidence": finding.get("confidence"),
                "enrichment": finding.get("enrichment", {}),
                "risk_score": finding.get("risk_score", 0.0),
                "severity": finding.get("severity", "low"),
                "created_at": result.get("created_at"),
            }
        )
    return rows


class RowsRepository:
    """Serves processed rows exactly like FindingsRepository.list."""

    def __init__(self, rows: list[dict]) -> None:
        self.rows = rows
        self.calls: list[dict] = []

    def list(self, **kwargs) -> list[dict]:
        self.calls.append(kwargs)
        filtered = list(self.rows)
        for key in ("severity", "indicator_type", "source_name", "event_id"):
            value = kwargs.get(key)
            if value:
                filtered = [r for r in filtered if r.get(key) == value]
        offset = kwargs.get("offset", 0)
        limit = kwargs.get("limit", 50)
        return filtered[offset : offset + limit]


@pytest.fixture()
def server(monkeypatch):
    import socket

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    monkeypatch.setattr(default_settings, "api_key", "")
    repo = RowsRepository(ROWS)

    monkeypatch.setattr(taxii_server, "_repository", lambda: repo)

    config = uvicorn.Config("app.main:app", host="127.0.0.1", port=port, log_level="error")
    srv = uvicorn.Server(config)
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    for _ in range(100):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                break
        except OSError:
            time.sleep(0.05)
    else:
        raise RuntimeError("server did not start")
    try:
        yield f"http://127.0.0.1:{port}/taxii/", repo
    finally:
        srv.should_exit = True
        thread.join(timeout=5)


def test_collector_to_taxii_objects_e2e(server):
    """Collector -> pipeline -> STIX -> TAXII -> external client."""
    url, repo = server
    taxii = t21.Server(url)
    collection = taxii.api_roots[0].collections[0]

    env = collection.get_objects(limit=100)
    objects = env["objects"]
    assert objects, "TAXII must return objects"
    types = {o["type"] for o in objects}
    # Every STIX type the mapping produces is represented.
    assert {
        "identity",
        "indicator",
        "ipv4-addr",
        "observed-data",
        "report",
    } <= types

    for obj in objects:
        if obj["type"] == "indicator":
            assert "[.]" not in obj["pattern"], "defanged value leaked into pattern"
    assert repo.calls, "repository must be consulted"


def test_collector_to_taxii_matches_processed_findings(server):
    """Every processed finding surfaces as a STIX object via TAXII."""
    url, _ = server
    taxii = t21.Server(url)
    collection = taxii.api_roots[0].collections[0]

    env = collection.get_objects(limit=100)
    indicator_values = {
        o["pattern"] for o in env["objects"] if o["type"] == "indicator"
    }
    processed_values = {
        f"[ipv4-addr:value = '{r['indicator_value'].replace('[.]', '.')}']"
        for r in ROWS
        if r["indicator_type"] == "ipv4"
    }
    assert processed_values <= indicator_values


def test_bundle_round_trips_after_sharing(server):
    """Objects served by TAXII are valid STIX 2.1."""
    import stix2

    url, _ = server
    taxii = t21.Server(url)
    collection = taxii.api_roots[0].collections[0]
    env = collection.get_objects(limit=100)
    parsed = stix2.parse(
        stix2.Bundle(objects=env["objects"], allow_custom=True).serialize(),
        allow_custom=True,
    )
    assert len(parsed.objects) == len(env["objects"])


ROWS: list[dict] = []


def _build_rows() -> list[dict]:
    event = _collect_feodo_event()
    result = _run_pipeline(event)
    return _rows_from_processed(result)


ROWS = _build_rows()