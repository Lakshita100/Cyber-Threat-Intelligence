"""Diagnostic script to audit Neo4j graph data and PostgreSQL investigations.

Run from the project root:
    python scripts/diagnose_correlation.py

Requires: neo4j, psycopg (already in requirements)
"""

from __future__ import annotations

import json
import sys
import time
from datetime import datetime, timezone

NEO4J_URI = "bolt://localhost:7687"
NEO4J_AUTH = ("neo4j", "change-me")
PG_DSN = "postgresql://cti:cti@localhost:5432/cti"


def _section(title: str) -> None:
    print(f"\n{'='*60}")
    print(f"  {title}")
    print(f"{'='*60}")


def diagnose_neo4j() -> dict:
    """Connect to Neo4j and run diagnostic queries."""
    try:
        from neo4j import GraphDatabase
    except ImportError:
        print("ERROR: neo4j driver not installed. Run: pip install neo4j")
        return {}

    _section("NEO4J CONNECTION")
    try:
        driver = GraphDatabase.driver(NEO4J_URI, auth=NEO4J_AUTH, connection_timeout=5)
        driver.verify_connectivity()
        print(f"Connected to {NEO4J_URI}")
    except Exception as e:
        print(f"FAILED to connect to Neo4j: {e}")
        print("Neo4j may not be running. Start it with: docker compose up neo4j")
        return {"connected": False, "error": str(e)}

    results = {"connected": True}

    with driver.session() as session:
        # Node counts by label
        _section("NEO4J NODES")
        try:
            rows = session.run(
                "MATCH (n) RETURN labels(n)[0] AS label, count(*) AS count "
                "ORDER BY count DESC"
            ).data()
            total_nodes = 0
            for r in rows:
                print(f"  {r['label']}: {r['count']}")
                total_nodes += r["count"]
            print(f"  TOTAL: {total_nodes}")
            results["node_counts"] = {r["label"]: r["count"] for r in rows}
            results["total_nodes"] = total_nodes
        except Exception as e:
            print(f"  Error querying nodes: {e}")
            results["node_counts"] = {}
            results["total_nodes"] = 0

        # Relationship counts by type
        _section("NEO4J RELATIONSHIPS")
        try:
            rows = session.run(
                "MATCH ()-[r]->() RETURN type(r) AS rel, count(*) AS count "
                "ORDER BY count DESC"
            ).data()
            total_rels = 0
            for r in rows:
                print(f"  {r['rel']}: {r['count']}")
                total_rels += r["count"]
            print(f"  TOTAL: {total_rels}")
            results["rel_counts"] = {r["rel"]: r["count"] for r in rows}
            results["total_rels"] = total_rels
        except Exception as e:
            print(f"  Error querying relationships: {e}")
            results["rel_counts"] = {}
            results["total_rels"] = 0

        # Sample indicators
        _section("SAMPLE INDICATORS (first 10)")
        try:
            rows = session.run(
                "MATCH (i:Indicator) RETURN i.type AS type, i.value AS value, "
                "i.risk_score AS risk, i.severity AS severity, "
                "i.first_seen_at AS first_seen, i.last_seen_at AS last_seen "
                "ORDER BY i.risk_score DESC LIMIT 10"
            ).data()
            for r in rows:
                print(f"  [{r['type']}] {r['value']}  risk={r.get('risk')}  sev={r.get('severity')}")
            results["sample_indicators"] = rows
        except Exception as e:
            print(f"  Error: {e}")
            results["sample_indicators"] = []

        # Shared indicators (indicators seen in multiple events)
        _section("SHARED INDICATORS (same indicator in multiple events)")
        try:
            rows = session.run(
                "MATCH (i:Indicator)<-[:CONTAINS]-(e:ObservationEvent) "
                "WITH i, count(DISTINCT e) AS event_count "
                "WHERE event_count > 1 "
                "RETURN i.type AS type, i.value AS value, event_count "
                "ORDER BY event_count DESC LIMIT 20"
            ).data()
            if rows:
                for r in rows:
                    print(f"  [{r['type']}] {r['value']} -> {r['event_count']} events")
            else:
                print("  No shared indicators found (each indicator appears in only 1 event)")
            results["shared_indicators"] = rows
        except Exception as e:
            print(f"  Error: {e}")
            results["shared_indicators"] = []

        # Co-occurring indicators (indicators that appear together in events)
        _section("INDICATOR CO-OCCURRENCE (indicators sharing events)")
        try:
            rows = session.run(
                "MATCH (i1:Indicator)<-[:CONTAINS]-(e:ObservationEvent)-[:CONTAINS]->(i2:Indicator) "
                "WHERE i1.value < i2.value "
                "WITH i1, i2, count(DISTINCT e) AS shared_events "
                "WHERE shared_events > 1 "
                "RETURN i1.type AS type1, i1.value AS val1, "
                "       i2.type AS type2, i2.value AS val2, shared_events "
                "ORDER BY shared_events DESC LIMIT 20"
            ).data()
            if rows:
                for r in rows:
                    print(f"  [{r['type1']}] {r['val1']} <-> [{r['type2']}] {r['val2']}  ({r['shared_events']} shared events)")
            else:
                print("  No co-occurring indicator pairs found")
            results["co_occurrence"] = rows
        except Exception as e:
            print(f"  Error: {e}")
            results["co_occurrence"] = []

        # CVE connections
        _section("VULNERABILITY / CVE NODES")
        try:
            rows = session.run(
                "MATCH (v:Vulnerability) "
                "OPTIONAL MATCH (v)<-[:MAPPED_TO]-(i:Indicator)<-[:CONTAINS]-(e:ObservationEvent) "
                "RETURN v.cve_id AS cve_id, v.cvss AS cvss, v.severity AS severity, "
                "       count(DISTINCT i) AS indicator_count, count(DISTINCT e) AS event_count "
                "ORDER BY v.cvss DESC LIMIT 20"
            ).data()
            if rows:
                for r in rows:
                    print(f"  {r['cve_id']}  CVSS={r.get('cvss')}  sev={r.get('severity')}  "
                          f"indicators={r.get('indicator_count')}  events={r.get('event_count')}")
            else:
                print("  No vulnerability nodes found")
            results["cves"] = rows
        except Exception as e:
            print(f"  Error: {e}")
            results["cves"] = []

        # Source diversity
        _section("SOURCE DIVERSITY (indicators seen by multiple sources)")
        try:
            rows = session.run(
                "MATCH (i:Indicator)<-[:CONTAINS]-(e:ObservationEvent)-[:REPORTED_BY]->(s:Source) "
                "WITH i, count(DISTINCT s.name) AS source_count, "
                "     collect(DISTINCT s.name) AS sources "
                "WHERE source_count > 1 "
                "RETURN i.type AS type, i.value AS value, source_count, sources "
                "ORDER BY source_count DESC LIMIT 20"
            ).data()
            if rows:
                for r in rows:
                    print(f"  [{r['type']}] {r['value']} -> {r['source_count']} sources: {r['sources']}")
            else:
                print("  No cross-source indicators found")
            results["source_diversity"] = rows
        except Exception as e:
            print(f"  Error: {e}")
            results["source_diversity"] = []

        # Connected components: events sharing indicators
        _section("EVENT CLUSTERS (events connected via shared indicators)")
        try:
            rows = session.run(
                "MATCH (e1:ObservationEvent)-[:CONTAINS]->(i:Indicator)<-[:CONTAINS]-(e2:ObservationEvent) "
                "WHERE e1.event_id < e2.event_id "
                "WITH e1, e2, count(DISTINCT i) AS shared_indicators "
                "RETURN e1.event_id AS event1, e2.event_id AS event2, shared_indicators "
                "ORDER BY shared_indicators DESC LIMIT 20"
            ).data()
            if rows:
                for r in rows:
                    print(f"  {r['event1']} <-> {r['event2']}  ({r['shared_indicators']} shared indicators)")
            else:
                print("  No event clusters found (events do not share indicators)")
            results["event_clusters"] = rows
        except Exception as e:
            print(f"  Error: {e}")
            results["event_clusters"] = []

        # Multi-hop paths
        _section("MULTI-HOP PATHS (2-hop paths between indicators)")
        try:
            rows = session.run(
                "MATCH path = (i1:Indicator)-[:MAPPED_TO*0..2]-(i2:Indicator) "
                "WHERE i1.value <> i2.value AND length(path) > 1 "
                "WITH i1, i2, path, [r IN relationships(path) | type(r)] AS rel_types "
                "RETURN i1.type AS type1, i1.value AS val1, "
                "       i2.type AS type2, i2.value AS val2, "
                "       rel_types "
                "LIMIT 20"
            ).data()
            if rows:
                for r in rows:
                    print(f"  [{r['type1']}] {r['val1']} --{r['rel_types']}--> [{r['type2']}] {r['val2']}")
            else:
                print("  No multi-hop paths found")
            results["multi_hop"] = rows
        except Exception as e:
            print(f"  Error: {e}")
            results["multi_hop"] = []

    driver.close()
    return results


def diagnose_postgres() -> dict:
    """Check PostgreSQL investigations and findings tables."""
    _section("POSTGRESQL INVESTIGATIONS TABLE")
    try:
        import psycopg
        from psycopg.rows import dict_row
    except ImportError:
        print("ERROR: psycopg not installed")
        return {}

    results = {}
    try:
        with psycopg.connect(PG_DSN, row_factory=dict_row) as conn:
            # Check if investigations table exists
            table_check = conn.execute(
                "SELECT EXISTS ("
                "  SELECT FROM information_schema.tables "
                "  WHERE table_name = 'investigations'"
                ") AS exists"
            ).fetchone()
            investigations_exists = table_check["exists"] if table_check else False
            print(f"  investigations table exists: {investigations_exists}")
            results["investigations_exists"] = investigations_exists

            if investigations_exists:
                # Count investigations
                count_row = conn.execute("SELECT count(*) AS cnt FROM investigations").fetchone()
                total = count_row["cnt"] if count_row else 0
                print(f"  Total investigations: {total}")
                results["total_investigations"] = total

                # Active investigations
                active_row = conn.execute(
                    "SELECT count(*) AS cnt FROM investigations WHERE status = 'ACTIVE'"
                ).fetchone()
                active = active_row["cnt"] if active_row else 0
                print(f"  Active investigations: {active}")
                results["active_investigations"] = active

                # Sample investigations
                if total > 0:
                    rows = conn.execute(
                        "SELECT id, title, status, overall_risk, overall_confidence, "
                        "first_seen, last_seen "
                        "FROM investigations ORDER BY overall_risk DESC LIMIT 5"
                    ).fetchall()
                    for r in rows:
                        print(f"  #{r['id']} [{r['status']}] risk={r.get('overall_risk')} "
                              f"conf={r.get('overall_confidence')} {r['title']}")
                    results["sample_investigations"] = [dict(r) for r in rows]

            # Check findings with/without investigation_id
            _section("POSTGRESQL FINDINGS")
            findings_count = conn.execute("SELECT count(*) AS cnt FROM findings").fetchone()
            total_findings = findings_count["cnt"] if findings_count else 0
            print(f"  Total findings: {total_findings}")
            results["total_findings"] = total_findings

            if investigations_exists:
                correlated = conn.execute(
                    "SELECT count(*) AS cnt FROM findings WHERE investigation_id IS NOT NULL"
                ).fetchone()
                correlated_count = correlated["cnt"] if correlated else 0
                uncorrelated = total_findings - correlated_count
                print(f"  Findings with investigation_id: {correlated_count}")
                print(f"  Findings WITHOUT investigation_id: {uncorrelated}")
                results["correlated_findings"] = correlated_count
                results["uncorrelated_findings"] = uncorrelated

            # Unique events
            events_count = conn.execute(
                "SELECT count(DISTINCT (event_id, source_name)) AS cnt FROM findings"
            ).fetchone()
            print(f"  Unique events (event_id + source_name): {events_count['cnt'] if events_count else 0}")

            # Severity distribution
            sev_rows = conn.execute(
                "SELECT severity, count(*) AS cnt FROM findings GROUP BY severity ORDER BY cnt DESC"
            ).fetchall()
            print("  Severity distribution:")
            for r in sev_rows:
                print(f"    {r['severity']}: {r['cnt']}")

    except Exception as e:
        print(f"  PostgreSQL error: {e}")
        results["pg_error"] = str(e)

    return results


def main():
    print("OSINT CTI Platform - Correlation Diagnostic")
    print(f"Timestamp: {datetime.now(timezone.utc).isoformat()}")

    neo4j_results = diagnose_neo4j()
    pg_results = diagnose_postgres()

    _section("ROOT CAUSE ANALYSIS")

    # Analyze findings
    neo4j_connected = neo4j_results.get("connected", False)
    total_nodes = neo4j_results.get("total_nodes", 0)
    total_rels = neo4j_results.get("total_rels", 0)
    shared = neo4j_results.get("shared_indicators", [])
    clusters = neo4j_results.get("event_clusters", [])
    pg_exists = pg_results.get("investigations_exists", False)
    total_investigations = pg_results.get("total_investigations", 0)
    total_findings = pg_results.get("total_findings", 0)
    uncorrelated = pg_results.get("uncorrelated_findings", 0)

    issues = []

    if not neo4j_connected:
        issues.append("CRITICAL: Neo4j is not reachable. Graph data cannot be read.")

    if total_nodes == 0:
        issues.append("Neo4j has NO nodes. Data ingestion may not be writing to Neo4j.")

    if total_rels == 0:
        issues.append("Neo4j has NO relationships. Graph correlation data is missing.")

    if not shared and total_nodes > 0:
        issues.append("No shared indicators found in Neo4j. Each indicator appears in only 1 event - no correlation possible via shared IOCs.")

    if not clusters and total_nodes > 0:
        issues.append("No event clusters found. Events do not share indicators.")

    if not pg_exists:
        issues.append("CRITICAL: PostgreSQL 'investigations' table does not exist. ThreatStoryService schema was never initialized.")

    if pg_exists and total_investigations == 0:
        issues.append("PostgreSQL 'investigations' table is EMPTY. The reconcile_window() has never been run, and no new events have triggered story creation since deployment.")

    if pg_exists and uncorrelated > 0:
        issues.append(f"{uncorrelated} findings have no investigation_id. These were ingested before correlation was deployed or reconcile was not run.")

    if issues:
        print("\nFOUND ISSUES:")
        for i, issue in enumerate(issues, 1):
            print(f"  {i}. {issue}")
    else:
        print("\nNo issues found. The correlation pipeline appears to be working.")

    _section("RECOMMENDED FIXES")
    if pg_exists and total_investigations == 0 and total_findings > 0:
        print("  1. Run reconcile to backfill existing findings into stories:")
        print("     POST /threat-stories/reconcile")
        print("     (requires X-API-Key header with admin key)")
        print()
        print("  2. OR run this diagnostic's auto-fix to create stories from Neo4j data")

    if not pg_exists:
        print("  1. Initialize the ThreatStoryService schema:")
        print("     Call ThreatStoryService.init_schema() to create the investigations tables")

    if neo4j_connected and total_nodes > 0 and total_rels > 0 and not shared:
        print("  3. Neo4j has data but no shared indicators.")
        print("     Correlation may require cross-source observations or infrastructure links.")
        print("     Check if multiple sources are reporting the same indicators.")

    print()


if __name__ == "__main__":
    main()
