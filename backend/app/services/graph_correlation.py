"""Graph-based threat story correlation service.

Derives threat stories directly from Neo4j graph clusters when the
PostgreSQL investigations table is empty or incomplete. This ensures
the frontend always shows real correlated intelligence as long as
Neo4j contains connected indicator/event data.

The service queries Neo4j for:
- Shared indicators across events
- Indicator co-occurrence patterns
- Cross-source observations
- CVE/vulnerability links
- Infrastructure clusters

And returns structured investigation objects that the frontend
can render as Threat DNA stories.
"""

from __future__ import annotations

import contextlib
import hashlib
from collections import defaultdict
from datetime import datetime
from typing import Any

import structlog

logger = structlog.get_logger(__name__)


class GraphCorrelationService:
    """Derives threat stories from Neo4j graph clusters."""

    def __init__(self, neo4j_uri: str, neo4j_auth: tuple[str, str]) -> None:
        self._uri = neo4j_uri
        self._auth = neo4j_auth
        self._driver = None

    def _get_driver(self):
        if self._driver is None:
            from neo4j import GraphDatabase
            self._driver = GraphDatabase.driver(self._uri, auth=self._auth, connection_timeout=5)
        return self._driver

    def close(self) -> None:
        if self._driver:
            with contextlib.suppress(Exception):
                self._driver.close()
            self._driver = None

    # ------------------------------------------------------------------ #
    # Health check
    # ------------------------------------------------------------------ #

    def health(self) -> dict[str, Any]:
        """Return diagnostic information about the Neo4j graph."""
        try:
            driver = self._get_driver()
            driver.verify_connectivity()
        except Exception as e:  # noqa: BLE001
            return {
                "neo4j_connected": False,
                "error": str(e),
                "neo4j_nodes": 0,
                "neo4j_relationships": 0,
            }

        with driver.session() as session:
            node_counts = {}
            for r in session.run("MATCH (n) RETURN labels(n)[0] AS label, count(*) AS count ORDER BY count DESC"):
                node_counts[r["label"]] = r["count"]
            total_nodes = sum(node_counts.values())

            rel_counts = {}
            for r in session.run("MATCH ()-[r]->() RETURN type(r) AS rel, count(*) AS count ORDER BY count DESC"):
                rel_counts[r["rel"]] = r["count"]
            total_rels = sum(rel_counts.values())

            # Count candidate clusters
            cluster_count = 0
            try:
                rows = session.run(
                    "MATCH (e1:ObservationEvent)-[:CONTAINS]->(i:Indicator)<-[:CONTAINS]-(e2:ObservationEvent) "
                    "WHERE e1.event_id < e2.event_id "
                    "WITH e1, e2, count(DISTINCT i) AS shared "
                    "WHERE shared >= 2 "
                    "RETURN count(*) AS clusters"
                ).data()
                cluster_count = rows[0]["clusters"] if rows else 0
            except Exception:  # noqa: BLE001
                pass

        return {
            "neo4j_connected": True,
            "neo4j_nodes": total_nodes,
            "neo4j_relationships": total_rels,
            "node_counts": node_counts,
            "relationship_counts": rel_counts,
            "candidate_clusters": cluster_count,
        }

    # ------------------------------------------------------------------ #
    # Derive threat stories from graph
    # ------------------------------------------------------------------ #

    def derive_stories(self, limit: int = 50) -> list[dict[str, Any]]:
        """Derive threat stories from Neo4j graph clusters.

        Returns a list of investigation-like objects derived from
        connected components in the Neo4j graph.
        """
        try:
            driver = self._get_driver()
            driver.verify_connectivity()
        except Exception as e:  # noqa: BLE001
            logger.warning("graph_correlation_neo4j_unavailable", error=str(e))
            return []

        clusters = self._find_clusters(driver)
        stories = []
        for cluster in clusters:
            story = self._build_story(driver, cluster)
            if story:
                stories.append(story)

        # Sort by risk score descending
        stories.sort(key=lambda s: s.get("risk_score", 0), reverse=True)
        return stories[:limit]

    def _find_clusters(self, driver) -> list[dict[str, Any]]:
        """Find connected event clusters via shared indicators."""
        with driver.session() as session:
            # Find events that share indicators (2+ shared indicators = strong signal)
            rows = session.run(
                "MATCH (e1:ObservationEvent)-[:CONTAINS]->(i:Indicator)<-[:CONTAINS]-(e2:ObservationEvent) "
                "WHERE e1.event_id < e2.event_id "
                "WITH e1, e2, collect(DISTINCT i.value) AS shared_values, "
                "     collect(DISTINCT i.type) AS shared_types, "
                "     count(DISTINCT i) AS shared_count "
                "WHERE shared_count >= 2 "
                "RETURN e1.event_id AS event1, e2.event_id AS event2, "
                "       shared_values, shared_types, shared_count "
                "ORDER BY shared_count DESC "
                "LIMIT 200"
            ).data()

        if not rows:
            return []

        # Build adjacency list for union-find clustering
        adjacency: dict[str, set[str]] = defaultdict(set)
        edge_data: dict[tuple[str, str], dict] = {}
        for r in rows:
            e1, e2 = r["event1"], r["event2"]
            adjacency[e1].add(e2)
            adjacency[e2].add(e1)
            edge_data[(min(e1, e2), max(e1, e2))] = {
                "shared_values": r["shared_values"],
                "shared_types": r["shared_types"],
                "shared_count": r["shared_count"],
            }

        # Union-find to group connected events
        parent: dict[str, str] = {}

        def find(x: str) -> str:
            while parent.get(x, x) != x:
                parent[x] = parent.get(parent[x], parent[x])
                x = parent[x]
            return x

        def union(a: str, b: str) -> None:
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[ra] = rb

        for e1 in adjacency:
            for e2 in adjacency[e1]:
                union(e1, e2)

        # Group events by cluster root
        clusters_map: dict[str, list[str]] = defaultdict(list)
        all_events = set(adjacency.keys())
        for e in all_events:
            root = find(e)
            clusters_map[root].append(e)

        # Filter: clusters with 2+ events
        clusters = []
        for _root, events in clusters_map.items():
            if len(events) < 2:
                continue
            # Collect all shared indicators for this cluster
            all_shared = set()
            for e1 in events:
                for e2 in events:
                    if e1 < e2:
                        key = (e1, e2)
                    elif e2 < e1:
                        key = (e2, e1)
                    else:
                        continue
                    if key in edge_data:
                        all_shared.update(edge_data[key]["shared_values"])
            clusters.append({
                "events": events,
                "shared_indicators": list(all_shared),
                "event_count": len(events),
                "indicator_overlap": len(all_shared),
            })

        # Sort by size (largest clusters first)
        clusters.sort(key=lambda c: int(c["event_count"]), reverse=True)  # type: ignore[call-overload]
        return clusters

    def _build_story(self, driver, cluster: dict[str, Any]) -> dict[str, Any] | None:
        """Build a structured story from a cluster of related events."""
        event_ids = cluster["events"]
        if len(event_ids) < 2:
            return None

        with driver.session() as session:
            # Get event details
            event_rows = session.run(
                "MATCH (e:ObservationEvent) "
                "WHERE e.event_id IN $ids "
                "RETURN e.event_id AS event_id, e.source_name AS source_name, "
                "       e.source_type AS source_type, e.collected_at AS collected_at, "
                "       e.severity AS severity, e.risk_score AS risk_score "
                "ORDER BY e.collected_at ASC",
                ids=event_ids,
            ).data()

            if not event_rows:
                return None

            # Get all indicators for these events
            indicator_rows = session.run(
                "MATCH (e:ObservationEvent)-[:CONTAINS]->(i:Indicator) "
                "WHERE e.event_id IN $ids "
                "RETURN i.type AS type, i.value AS value, i.risk_score AS risk, "
                "       i.severity AS severity, i.confidence AS confidence, "
                "       i.first_seen_at AS first_seen, i.last_seen_at AS last_seen, "
                "       collect(DISTINCT e.event_id) AS events, "
                "       count(DISTINCT e.event_id) AS event_count "
                "ORDER BY i.risk_score DESC",
                ids=event_ids,
            ).data()

            # Get sources
            source_rows = session.run(
                "MATCH (e:ObservationEvent)-[:REPORTED_BY]->(s:Source) "
                "WHERE e.event_id IN $ids "
                "RETURN s.name AS name, s.type AS type, "
                "       count(DISTINCT e.event_id) AS event_count, "
                "       min(e.collected_at) AS first_seen, max(e.collected_at) AS last_seen "
                "ORDER BY event_count DESC",
                ids=event_ids,
            ).data()

            # Get CVEs
            cve_rows = session.run(
                "MATCH (e:ObservationEvent)-[:CONTAINS]->(i:Indicator)-[:MAPPED_TO]->(v:Vulnerability) "
                "WHERE e.event_id IN $ids "
                "RETURN v.cve_id AS cve_id, v.cvss AS cvss, v.severity AS severity, "
                "       v.description AS description, v.published_at AS published "
                "ORDER BY v.cvss DESC",
                ids=event_ids,
            ).data()

            # Get ATT&CK techniques
            technique_rows = session.run(
                "MATCH (e:ObservationEvent)-[:CONTAINS]->(i:Indicator)-[:MAPPED_TO]->(ap:AttackPattern) "
                "WHERE e.event_id IN $ids "
                "RETURN ap.technique_id AS technique_id, ap.name AS name, "
                "       collect(DISTINCT i.value) AS indicators "
                "ORDER BY ap.technique_id",
                ids=event_ids,
            ).data()

        # Compute aggregates
        sources = list({r["name"] for r in source_rows if r.get("name")})
        source_count = len(sources)
        indicator_count = len(indicator_rows)
        cve_count = len(cve_rows)

        # Risk: max event risk + bonuses
        event_risks = [float(r.get("risk_score") or 0) for r in event_rows if r.get("risk_score") is not None]
        indicator_risks = [float(r.get("risk") or 0) for r in indicator_rows if r.get("risk") is not None]
        all_risks = event_risks + indicator_risks
        base_risk = max(all_risks) * 100 if all_risks else 50.0
        multi_source_bonus = min(10, 4 * max(0, source_count - 1))
        correlation_bonus = min(8, 2 * max(0, indicator_count - 1))
        cve_bonus = min(5, cve_count)
        risk_score = min(100, round(base_risk + multi_source_bonus + correlation_bonus + cve_bonus))

        # Confidence: based on evidence strength
        shared_indicator_count = cluster["indicator_overlap"]
        conf_score = 0
        conf_score += min(30, 10 * source_count)
        conf_score += min(25, 5 * shared_indicator_count)
        conf_score += min(15, 3 * indicator_count)
        conf_score += min(15, 5 * cve_count)
        if len(event_ids) >= 3:
            conf_score += 10
        confidence = min(100, conf_score)

        # Timeline
        timeline = []
        for r in event_rows:
            ts = r.get("collected_at")
            if isinstance(ts, datetime):
                ts = ts.isoformat()
            timeline.append({
                "event_id": r["event_id"],
                "source_name": r.get("source_name", ""),
                "severity": r.get("severity", "low"),
                "collected_at": ts,
            })
        timeline.sort(key=lambda t: t.get("collected_at") or "")

        # Time window
        first_seen = event_rows[0].get("collected_at") if event_rows else None
        last_seen = event_rows[-1].get("collected_at") if event_rows else None
        if isinstance(first_seen, datetime):
            first_seen = first_seen.isoformat()
        if isinstance(last_seen, datetime):
            last_seen = last_seen.isoformat()

        # Generate title
        title = self._generate_title(indicator_rows, cve_rows, sources)

        # Correlation reasons
        reasons = []
        if shared_indicator_count > 0:
            reasons.append(f"{shared_indicator_count} indicator(s) shared across {len(event_ids)} events")
        if source_count > 1:
            reasons.append(f"observed by {source_count} independent sources")
        if cve_count > 0:
            reasons.append(f"{cve_count} CVE(s) linked through NVD enrichment")
        if len(event_ids) >= 3:
            reasons.append(f"persistent activity across {len(event_ids)} events")
        if technique_rows:
            reasons.append(f"{len(technique_rows)} ATT&CK technique(s) mapped")

        # Build story ID from cluster hash
        story_hash = hashlib.md5(
            "|".join(sorted(event_ids)).encode()
        ).hexdigest()[:12]

        return {
            "id": f"graph-{story_hash}",
            "title": title,
            "status": "ACTIVE",
            "risk_score": risk_score,
            "confidence_score": confidence,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "event_count": len(event_ids),
            "indicator_count": indicator_count,
            "source_count": source_count,
            "cve_count": cve_count,
            "events": [
                {
                    "event_id": r["event_id"],
                    "source_name": r.get("source_name", ""),
                    "source_type": r.get("source_type", ""),
                    "collected_at": r.get("collected_at").isoformat() if isinstance(r.get("collected_at"), datetime) else r.get("collected_at"),
                    "severity": r.get("severity", "low"),
                    "risk_score": r.get("risk_score"),
                }
                for r in event_rows
            ],
            "indicators": [
                {
                    "type": r["type"],
                    "value": r["value"],
                    "risk": r.get("risk"),
                    "severity": r.get("severity"),
                    "confidence": r.get("confidence"),
                    "first_seen": r.get("first_seen").isoformat() if isinstance(r.get("first_seen"), datetime) else r.get("first_seen"),
                    "last_seen": r.get("last_seen").isoformat() if isinstance(r.get("last_seen"), datetime) else r.get("last_seen"),
                    "event_count": r.get("event_count", 0),
                }
                for r in indicator_rows
            ],
            "sources": [
                {
                    "name": r["name"],
                    "type": r.get("type", ""),
                    "event_count": r.get("event_count", 0),
                    "first_seen": r.get("first_seen").isoformat() if isinstance(r.get("first_seen"), datetime) else r.get("first_seen"),
                    "last_seen": r.get("last_seen").isoformat() if isinstance(r.get("last_seen"), datetime) else r.get("last_seen"),
                }
                for r in source_rows
            ],
            "cves": [
                {
                    "cve_id": r["cve_id"],
                    "cvss": r.get("cvss"),
                    "severity": r.get("severity"),
                    "description": r.get("description"),
                    "published": r.get("published").isoformat() if isinstance(r.get("published"), datetime) else r.get("published"),
                }
                for r in cve_rows
            ],
            "techniques": [
                {
                    "technique_id": r["technique_id"],
                    "name": r.get("name"),
                    "indicators": r.get("indicators", []),
                }
                for r in technique_rows
            ],
            "timeline": timeline,
            "correlation_reasons": reasons,
            "data_source": "neo4j",
        }

    def _generate_title(
        self,
        indicators: list[dict],
        cves: list[dict],
        sources: list[str],
    ) -> str:
        """Generate an evidence-based title from graph data."""
        if not indicators:
            return "Correlated Threat Activity"

        # Find the dominant indicator type
        type_counts: dict[str, int] = defaultdict(int)
        for ind in indicators:
            type_counts[ind["type"]] += 1

        dominant_type = max(type_counts, key=lambda k: type_counts[k]) if type_counts else ""

        # Find the highest-risk indicator
        high_risk = [i for i in indicators if (i.get("risk") or 0) >= 0.8]

        if cves:
            primary_cve = cves[0]["cve_id"]
            if len(cves) > 1:
                return f"Threat Activity Cluster — {primary_cve} + {len(cves) - 1} more CVEs"
            return f"Threat Activity Linked to {primary_cve}"

        if high_risk:
            primary = high_risk[0]
            label = primary["value"][:40]
            return f"Suspicious Infrastructure — {label}"

        if dominant_type == "domain":
            domains = [i["value"] for i in indicators if i["type"] == "domain"][:3]
            if len(domains) > 1:
                return f"Domain Activity Cluster — {len(domains)} domains"
            return f"Domain Investigation — {domains[0][:40]}"

        if dominant_type in ("ipv4", "ipv6"):
            ips = [i["value"] for i in indicators if i["type"] in ("ipv4", "ipv6")][:3]
            if len(ips) > 1:
                return f"IP Infrastructure Cluster — {len(ips)} addresses"
            return f"IP Activity — {ips[0][:40]}"

        if dominant_type == "url":
            return f"URL Activity Cluster — {type_counts['url']} indicators"

        if dominant_type in ("sha256", "sha1", "md5"):
            return f"Malware Hash Cluster — {type_counts[dominant_type]} hashes"

        if sources:
            return f"Cross-Source Indicator Cluster — {len(sources)} sources"

        return f"Correlated Indicator Cluster — {len(indicators)} indicators"


__all__ = ["GraphCorrelationService"]
