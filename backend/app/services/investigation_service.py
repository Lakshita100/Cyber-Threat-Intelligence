"""Neo4j-derived investigation service.

Builds complete investigation DTOs directly from Neo4j graph data.
"""

from __future__ import annotations

import contextlib
import hashlib
from collections import defaultdict
from datetime import datetime
from typing import Any

import structlog
from neo4j import GraphDatabase

logger = structlog.get_logger(__name__)


class InvestigationService:
    """Builds investigation objects from Neo4j graph clusters."""

    def __init__(self, neo4j_uri: str, neo4j_auth: tuple[str, str]) -> None:
        self._uri = neo4j_uri
        self._auth = neo4j_auth
        self._driver = None

    def _get_driver(self):
        if self._driver is None:
            self._driver = GraphDatabase.driver(self._uri, auth=self._auth, connection_timeout=5)
        return self._driver

    def close(self) -> None:
        if self._driver:
            with contextlib.suppress(Exception):
                self._driver.close()
            self._driver = None

    def health(self) -> dict[str, Any]:
        try:
            driver = self._get_driver()
            driver.verify_connectivity()
        except Exception as e:  # noqa: BLE001
            return {"neo4j_connected": False, "error": str(e)}
        with driver.session() as session:
            node_counts = {}
            for r in session.run("MATCH (n) RETURN labels(n)[0] AS label, count(*) AS c ORDER BY c DESC"):
                node_counts[r["label"]] = r["c"]
            rel_counts = {}
            for r in session.run("MATCH ()-[r]->() RETURN type(r) AS rel, count(*) AS c ORDER BY c DESC"):
                rel_counts[r["rel"]] = r["c"]
            cluster_count = 0
            try:
                rows = session.run(
                    "MATCH (e1:ObservationEvent)-[:CONTAINS]->(i:Indicator)<-[:CONTAINS]-(e2:ObservationEvent) "
                    "WHERE e1.event_id < e2.event_id "
                    "WITH e1, e2, count(DISTINCT i) AS shared WHERE shared >= 2 RETURN count(*) AS cnt"
                ).data()
                cluster_count = rows[0]["cnt"] if rows else 0
            except Exception:  # noqa: BLE001
                pass
        return {
            "neo4j_connected": True,
            "nodes": sum(node_counts.values()),
            "relationships": sum(rel_counts.values()),
            "node_counts": node_counts,
            "relationship_counts": rel_counts,
            "clusters": cluster_count,
        }

    def list_investigations(self, limit: int = 50) -> list[dict[str, Any]]:
        clusters = self._find_clusters()
        investigations = []
        for cluster in clusters:
            inv = self._build_investigation(cluster)
            if inv:
                investigations.append(inv)
        investigations.sort(key=lambda i: i.get("overall_risk", 0), reverse=True)
        return investigations[:limit]

    def get_investigation(self, investigation_id: str) -> dict[str, Any] | None:
        clusters = self._find_clusters()
        for cluster in clusters:
            inv = self._build_investigation(cluster)
            if inv and inv["id"] == investigation_id:
                return inv
        return None

    def _find_clusters(self) -> list[dict[str, Any]]:
        try:
            driver = self._get_driver()
            driver.verify_connectivity()
        except Exception:  # noqa: BLE001
            return []
        with driver.session() as session:
            rows = session.run(
                "MATCH (e1:ObservationEvent)-[:CONTAINS]->(i:Indicator)<-[:CONTAINS]-(e2:ObservationEvent) "
                "WHERE e1.event_id < e2.event_id "
                "WITH e1, e2, collect(DISTINCT i.value) AS sv, count(DISTINCT i) AS sc "
                "WHERE sc >= 2 "
                "RETURN e1.event_id AS event1, e2.event_id AS event2, sv, sc "
                "ORDER BY sc DESC LIMIT 500"
            ).data()
        if not rows:
            return []
        adjacency: dict[str, set[str]] = defaultdict(set)
        edge_data: dict[tuple[str, str], dict] = {}
        for r in rows:
            e1, e2 = r["event1"], r["event2"]
            adjacency[e1].add(e2)
            adjacency[e2].add(e1)
            edge_data[(min(e1, e2), max(e1, e2))] = {"sv": r["sv"], "sc": r["sc"]}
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
        clusters_map: dict[str, list[str]] = defaultdict(list)
        for e in set(adjacency.keys()):
            clusters_map[find(e)].append(e)
        clusters = []
        for _root, events in clusters_map.items():
            if len(events) < 2:
                continue
            all_shared: set[str] = set()
            for e1 in events:
                for e2 in events:
                    if e1 != e2:
                        key = (min(e1, e2), max(e1, e2))
                        if key in edge_data:
                            all_shared.update(edge_data[key]["sv"])
            clusters.append({"events": events, "shared_indicators": list(all_shared),
                             "event_count": len(events), "indicator_overlap": len(all_shared)})
        clusters.sort(key=lambda c: int(c["event_count"]), reverse=True)  # type: ignore[call-overload]
        return clusters

    def _build_investigation(self, cluster: dict[str, Any]) -> dict[str, Any] | None:
        event_ids = cluster["events"]
        if len(event_ids) < 2:
            return None
        try:
            driver = self._get_driver()
            driver.verify_connectivity()
        except Exception:  # noqa: BLE001
            return None
        with driver.session() as session:
            event_rows = session.run(
                "MATCH (e:ObservationEvent) WHERE e.event_id IN $ids "
                "RETURN e.event_id AS event_id, e.source_name AS source_name, "
                "e.source_type AS source_type, e.collected_at AS collected_at, "
                "e.severity AS severity, e.risk_score AS risk_score ORDER BY e.collected_at ASC",
                ids=event_ids,
            ).data()
            if not event_rows:
                return None
            indicator_rows = session.run(
                "MATCH (e:ObservationEvent)-[:CONTAINS]->(i:Indicator) WHERE e.event_id IN $ids "
                "RETURN i.type AS type, i.value AS value, i.risk_score AS risk, "
                "i.severity AS severity, i.confidence AS confidence, "
                "i.first_seen_at AS first_seen, i.last_seen_at AS last_seen, "
                "collect(DISTINCT e.event_id) AS events, count(DISTINCT e.event_id) AS event_count "
                "ORDER BY i.risk_score DESC", ids=event_ids,
            ).data()
            source_rows = session.run(
                "MATCH (e:ObservationEvent)-[:REPORTED_BY]->(s:Source) WHERE e.event_id IN $ids "
                "RETURN s.name AS name, s.type AS type, count(DISTINCT e.event_id) AS event_count, "
                "min(e.collected_at) AS first_seen, max(e.collected_at) AS last_seen ORDER BY event_count DESC",
                ids=event_ids,
            ).data()
            cve_rows = session.run(
                "MATCH (e:ObservationEvent)-[:CONTAINS]->(i:Indicator)-[:MAPPED_TO]->(v:Vulnerability) "
                "WHERE e.event_id IN $ids "
                "RETURN v.cve_id AS cve_id, v.cvss AS cvss, v.severity AS severity, "
                "v.description AS description, v.published_at AS published ORDER BY v.cvss DESC",
                ids=event_ids,
            ).data()
            technique_rows = session.run(
                "MATCH (e:ObservationEvent)-[:CONTAINS]->(i:Indicator)-[:MAPPED_TO]->(ap:AttackPattern) "
                "WHERE e.event_id IN $ids "
                "RETURN ap.technique_id AS technique_id, ap.name AS name, "
                "collect(DISTINCT i.value) AS indicators ORDER BY ap.technique_id",
                ids=event_ids,
            ).data()
            co_occur_rows = session.run(
                "MATCH (e1:ObservationEvent)-[:CONTAINS]->(i1:Indicator), "
                "(e2:ObservationEvent)-[:CONTAINS]->(i2:Indicator) "
                "WHERE e1.event_id < e2.event_id AND i1.value < i2.value "
                "AND e1.event_id IN $ids AND e2.event_id IN $ids "
                "WITH i1, i2, count(DISTINCT e1) AS shared WHERE shared >= 1 "
                "RETURN i1.value AS val1, i1.type AS type1, i2.value AS val2, i2.type AS type2, shared "
                "ORDER BY shared DESC LIMIT 100", ids=event_ids,
            ).data()

        sources = list({r["name"] for r in source_rows if r.get("name")})
        source_count = len(sources)
        indicator_count = len(indicator_rows)
        cve_count = len(cve_rows)
        event_risks = [float(r.get("risk_score") or 0) for r in event_rows if r.get("risk_score") is not None]
        indicator_risks = [float(r.get("risk") or 0) for r in indicator_rows if r.get("risk") is not None]
        all_risks = event_risks + indicator_risks
        base_risk = max(all_risks) * 100 if all_risks else 50.0
        risk_score = min(100, round(
            base_risk
            + min(10, 4 * max(0, source_count - 1))
            + min(8, 2 * max(0, indicator_count - 1))
            + min(5, cve_count)
            + min(7, cluster["indicator_overlap"])
        ))
        conf_score = (min(30, 10 * source_count) + min(25, 5 * cluster["indicator_overlap"])
                      + min(15, 3 * indicator_count) + min(15, 5 * cve_count))
        if len(event_ids) >= 3:
            conf_score += 10
        confidence = min(100, conf_score)

        first_seen_dt = last_seen_dt = None
        for r in event_rows:
            ts = r.get("collected_at")
            if isinstance(ts, datetime):
                if first_seen_dt is None or ts < first_seen_dt:
                    first_seen_dt = ts
                if last_seen_dt is None or ts > last_seen_dt:
                    last_seen_dt = ts
        first_seen = first_seen_dt.isoformat() if first_seen_dt else None
        last_seen = last_seen_dt.isoformat() if last_seen_dt else None

        title = self._generate_title(indicator_rows, cve_rows, sources)
        reasons = self._build_reasons(cluster, source_count, cve_count, event_ids, technique_rows)
        story_hash = hashlib.md5("|".join(sorted(event_ids)).encode()).hexdigest()[:12]

        graph_nodes, graph_edges, _seen_nodes = self._build_graph(
            event_rows, indicator_rows, source_rows, cve_rows, technique_rows, co_occur_rows
        )

        findings = []
        for f in event_rows:
            for ind in indicator_rows:
                if f["event_id"] in (ind.get("events") or []):
                    findings.append({
                        "event_id": f["event_id"],
                        "source_name": f.get("source_name", ""),
                        "source_type": f.get("source_type", ""),
                        "indicator_type": ind["type"],
                        "indicator_value": ind["value"],
                        "risk_score": ind.get("risk"),
                        "severity": ind.get("severity", "low"),
                        "confidence": ind.get("confidence"),
                        "observed_at": f.get("collected_at").isoformat() if isinstance(f.get("collected_at"), datetime) else None,
                    })

        return {
            "id": f"neo4j-{story_hash}",
            "title": title,
            "status": "ACTIVE",
            "overall_risk": risk_score,
            "overall_confidence": confidence,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "event_count": len(event_ids),
            "indicator_count": indicator_count,
            "source_count": source_count,
            "cve_count": cve_count,
            "entities": [
                {"indicator_type": ind["type"], "indicator_value": ind["value"],
                 "risk": round((ind.get("risk") or 0) * 100),
                 "first_seen": ind.get("first_seen").isoformat() if isinstance(ind.get("first_seen"), datetime) else None,
                 "last_seen": ind.get("last_seen").isoformat() if isinstance(ind.get("last_seen"), datetime) else None,
                 "source_count": source_count,
                 "sources": sources,
                 "finding_count": ind.get("event_count", 0)}
                for ind in indicator_rows
            ],
            "findings": findings,
            "sources": [{"name": s["name"], "type": s.get("type", ""), "event_count": s.get("event_count", 0)} for s in source_rows],
            "cves": [
                {"cve_id": c["cve_id"], "cvss": c.get("cvss"), "severity": c.get("severity"),
                 "description": c.get("description"),
                 "published": c.get("published").isoformat() if isinstance(c.get("published"), datetime) else None}
                for c in cve_rows
            ],
            "techniques": [{"technique_id": t["technique_id"], "name": t.get("name"), "indicators": t.get("indicators", [])} for t in technique_rows],
            "graph": {"nodes": graph_nodes, "edges": graph_edges},
            "correlation": {"reasons": reasons, "strength": cluster["indicator_overlap"]},
            "data_source": "neo4j",
        }

    def _build_graph(self, event_rows, indicator_rows, source_rows, cve_rows, technique_rows, co_occur_rows):
        graph_nodes = []
        graph_edges = []
        seen_nodes: set[str] = set()

        for ind in indicator_rows:
            nid = f"indicator:{ind['value']}"
            if nid not in seen_nodes:
                seen_nodes.add(nid)
                graph_nodes.append({"id": nid, "label": ind["value"][:50], "type": ind["type"],
                                    "kind": "indicator", "risk": ind.get("risk"), "severity": ind.get("severity")})
        for cve in cve_rows:
            nid = f"cve:{cve['cve_id']}"
            if nid not in seen_nodes:
                seen_nodes.add(nid)
                graph_nodes.append({"id": nid, "label": cve["cve_id"], "type": "cve", "kind": "vulnerability",
                                    "cvss": cve.get("cvss"), "severity": cve.get("severity")})
        for src in source_rows:
            nid = f"source:{src['name']}"
            if nid not in seen_nodes:
                seen_nodes.add(nid)
                graph_nodes.append({"id": nid, "label": src["name"], "type": "source", "kind": "source"})
        for tech in technique_rows:
            nid = f"technique:{tech['technique_id']}"
            if nid not in seen_nodes:
                seen_nodes.add(nid)
                graph_nodes.append({"id": nid, "label": tech.get("name") or tech["technique_id"],
                                    "type": "attack_pattern", "kind": "technique"})
        for evt in event_rows:
            nid = f"event:{evt['event_id']}"
            if nid not in seen_nodes:
                seen_nodes.add(nid)
                graph_nodes.append({"id": nid, "label": evt["event_id"][:20], "type": "event",
                                    "kind": "event", "source": evt.get("source_name", "")})

        for co in co_occur_rows:
            n1 = f"indicator:{co['val1']}"
            n2 = f"indicator:{co['val2']}"
            graph_edges.append({"from": n1, "to": n2, "relationship": "CO_OCCURS",
                                "confidence": "INFERRED", "source": "graph",
                                "evidence": f"co-occurred in {co['shared']} event(s)", "weight": co["shared"]})
        for evt in event_rows:
            eid = f"event:{evt['event_id']}"
            for ind in indicator_rows:
                if evt["event_id"] in (ind.get("events") or []):
                    iid = f"indicator:{ind['value']}"
                    graph_edges.append({"from": eid, "to": iid, "relationship": "CONTAINS",
                                        "confidence": "CONFIRMED", "source": evt.get("source_name", ""),
                                        "evidence": "event contains indicator"})
            sid = f"source:{evt.get('source_name', '')}"
            if sid in seen_nodes:
                graph_edges.append({"from": eid, "to": sid, "relationship": "REPORTED_BY",
                                    "confidence": "CONFIRMED", "source": evt.get("source_name", ""),
                                    "evidence": f"reported by {evt.get('source_name', '')}"})
        for ind in indicator_rows:
            iid = f"indicator:{ind['value']}"
            for cve in cve_rows:
                if ind["type"] == "cve" and ind["value"] == cve["cve_id"]:
                    cid = f"cve:{cve['cve_id']}"
                    graph_edges.append({"from": iid, "to": cid, "relationship": "MAPPED_TO",
                                        "confidence": "CONFIRMED", "source": "NVD",
                                        "evidence": f"{ind['value']} mapped to {cve['cve_id']}"})
        for tech in technique_rows:
            tid = f"technique:{tech['technique_id']}"
            for iv in tech.get("indicators", []):
                iid = f"indicator:{iv}"
                if iid in seen_nodes:
                    graph_edges.append({"from": iid, "to": tid, "relationship": "MAPPED_TO",
                                        "confidence": "CONFIRMED", "source": "MITRE",
                                        "evidence": f"mapped to technique {tech['technique_id']}"})

        return graph_nodes, graph_edges, seen_nodes

    def _build_reasons(self, cluster, source_count, cve_count, event_ids, technique_rows):
        reasons = []
        if cluster["indicator_overlap"] > 0:
            reasons.append(f"{cluster['indicator_overlap']} indicator(s) shared across {len(event_ids)} events")
        if source_count > 1:
            reasons.append(f"observed by {source_count} independent sources")
        if cve_count > 0:
            reasons.append(f"{cve_count} CVE(s) linked through NVD enrichment")
        if len(event_ids) >= 3:
            reasons.append(f"persistent activity across {len(event_ids)} events")
        if technique_rows:
            reasons.append(f"{len(technique_rows)} ATT&CK technique(s) mapped")
        if cluster["indicator_overlap"] >= 5:
            reasons.append(f"strong indicator overlap ({cluster['indicator_overlap']} shared IOCs)")
        return reasons

    def _generate_title(self, indicators, cves, sources):
        if cves:
            primary_cve = cves[0]["cve_id"]
            if len(cves) > 1:
                return f"Threat Activity Cluster \u2014 {primary_cve} + {len(cves) - 1} more CVEs"
            return f"Threat Activity Linked to {primary_cve}"
        high_risk = [i for i in indicators if (i.get("risk") or 0) >= 0.8]
        if high_risk:
            label = high_risk[0]["value"][:40]
            return f"Suspicious Infrastructure \u2014 {label}"
        type_counts: dict[str, int] = defaultdict(int)
        for ind in indicators:
            type_counts[ind["type"]] += 1
        dominant = max(type_counts, key=type_counts.get) if type_counts else ""
        if dominant == "domain":
            domains = [i["value"] for i in indicators if i["type"] == "domain"][:3]
            if len(domains) > 1:
                return f"Domain Activity Cluster \u2014 {len(domains)} domains"
            return f"Domain Investigation \u2014 {domains[0][:40]}"
        if dominant in ("ipv4", "ipv6"):
            ips = [i["value"] for i in indicators if i["type"] in ("ipv4", "ipv6")][:3]
            if len(ips) > 1:
                return f"IP Infrastructure Cluster \u2014 {len(ips)} addresses"
            return f"IP Activity \u2014 {ips[0][:40]}"
        if sources:
            return f"Cross-Source Indicator Cluster \u2014 {len(sources)} sources"
        return f"Correlated Indicator Cluster \u2014 {len(indicators)} indicators"
