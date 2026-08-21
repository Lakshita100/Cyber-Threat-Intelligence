"""Threat Story / Threat DNA correlation service (Level 6).

Turns independent findings into explainable investigations. A Threat Story
answers: WHAT happened, WHAT entities are involved, WHEN, WHERE the evidence
came from, HOW the entities are connected, WHY it is risky, HOW confident we
are, and what is CONFIRMED vs INFERRED/POTENTIAL.

Design principles
-----------------
* Deterministic, evidence-based, traceable, auditable. No LLM titles, no
  fabricated actors/campaigns.
* Correlates *after* a finding has been normalized and risk-scored, so it
  never sees raw unnormalized strings.
* Reuses the existing ``findings`` row as the system of record and the
  existing ``investigations`` table (Level 5) as the story store. This table
  is extended additively (status/first_seen/last_seen/overall_risk/
  overall_confidence) so analyst-created investigations keep working.
* Strong evidence may attach a finding to an existing story; weak evidence
  (temporal proximity, same-source only) is capped and can never, by itself,
  merge unrelated findings.
* Neo4j is consulted for graph-backed relationships but is strictly optional:
  if the graph is unreachable the story still works from PostgreSQL evidence.
"""

from __future__ import annotations

import contextlib
import re
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import structlog
from psycopg.rows import dict_row
from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from processing.correlation.reader import GraphReader

logger = structlog.get_logger(__name__)

#: Relationship types surfaced to the analyst. Statuses are always
#: CONFIRMED / INFERRED / POTENTIAL and never presented as fact unless the
#: underlying evidence is direct.
RELATIONSHIP_TYPES = (
    "SAME_INDICATOR",
    "MENTIONED_WITH",
    "ASSOCIATED_WITH",
    "APPEARED_IN_SOURCE",
    "RELATED_CVE",
    "RELATED_HASH",
    "RELATED_DOMAIN",
    "RELATED_IP",
)

_STRONG_TYPES = {
    "SAME_INDICATOR",
    "ASSOCIATED_WITH",
    "RELATED_CVE",
    "RELATED_HASH",
    "RELATED_DOMAIN",
    "RELATED_IP",
    "APPEARED_IN_SOURCE",
}

_STATUS_PRIORITY = {"CONFIRMED": 3, "INFERRED": 2, "POTENTIAL": 1}


class ThreatStorySettings(BaseSettings):
    """Configuration for the Threat Story correlation engine.

    Values are read from environment variables / ``.env`` (``THREAT_STORY_``
    prefix) and fall back to the shared platform URLs.
    """

    model_config = SettingsConfigDict(
        env_file=".env", env_prefix="THREAT_STORY_", extra="ignore"
    )

    postgres_url: str = Field(
        default="postgresql://cti:cti@postgres:5432/cti",
        validation_alias=AliasChoices("THREAT_STORY_POSTGRES_URL", "POSTGRES_URL"),
    )
    neo4j_uri: str = Field(
        default="bolt://neo4j:7687",
        validation_alias=AliasChoices("THREAT_STORY_NEO4J_URI", "NEO4J_URI"),
    )
    neo4j_username: str = Field(
        default="neo4j",
        validation_alias=AliasChoices(
            "THREAT_STORY_NEO4J_USERNAME", "NEO4J_AUTH_USERNAME", "NEO4J_USERNAME"
        ),
    )
    neo4j_password: str = Field(
        default="change-me",
        validation_alias=AliasChoices(
            "THREAT_STORY_NEO4J_PASSWORD", "NEO4J_AUTH_PASSWORD", "NEO4J_PASSWORD"
        ),
    )

    #: How far back to look for related findings/investigations (configurable).
    correlation_window_days: int = 7

    #: Correlation weights (initial, explainable defaults).
    same_indicator_weight: float = 1.0
    graph_relation_weight: float = 0.9
    domain_ip_weight: float = 0.85
    related_hash_weight: float = 0.9
    related_cve_weight: float = 0.6
    source_corroboration_weight: float = 0.5
    time_weight: float = 0.4
    same_source_weight: float = 0.1
    temporal_weight: float = 0.05

    #: Minimum score to attach a finding to an existing investigation.
    merge_threshold: float = 0.5
    #: Cap on weak contributions so proximity can never force a merge.
    weak_cap: float = 0.45

    #: Max findings scanned by the on-demand backfill reconcile step.
    reconcile_limit: int = 4000


_SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    id            BIGSERIAL PRIMARY KEY,
    event_id      TEXT NOT NULL,
    source_name   TEXT NOT NULL,
    source_type   TEXT NOT NULL,
    source_url    TEXT,
    record_id     TEXT,
    indicator_type TEXT NOT NULL,
    indicator_value TEXT NOT NULL,
    defanged      BOOLEAN NOT NULL DEFAULT TRUE,
    confidence    DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    enrichment    JSONB NOT NULL DEFAULT '{}',
    risk_score    DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    severity      TEXT NOT NULL DEFAULT 'low',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_findings_event_indicator
        UNIQUE (event_id, indicator_type, indicator_value)
);

CREATE TABLE IF NOT EXISTS investigations (
    id                BIGSERIAL PRIMARY KEY,
    title             TEXT NOT NULL,
    ioc_type          TEXT,
    ioc_value         TEXT,
    finding_id        BIGINT,
    notes             TEXT NOT NULL DEFAULT '',
    analyst           TEXT NOT NULL DEFAULT 'analyst',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    status            VARCHAR(50) NOT NULL DEFAULT 'ACTIVE',
    first_seen        TIMESTAMPTZ,
    last_seen         TIMESTAMPTZ,
    overall_risk      INTEGER CHECK (overall_risk BETWEEN 0 AND 100),
    overall_confidence INTEGER CHECK (overall_confidence BETWEEN 0 AND 100)
);

ALTER TABLE investigations ADD COLUMN IF NOT EXISTS status VARCHAR(50) NOT NULL DEFAULT 'ACTIVE';
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS first_seen TIMESTAMPTZ;
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS last_seen TIMESTAMPTZ;
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS overall_risk INTEGER CHECK (overall_risk BETWEEN 0 AND 100);
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS overall_confidence INTEGER CHECK (overall_confidence BETWEEN 0 AND 100);

CREATE INDEX IF NOT EXISTS idx_investigations_status     ON investigations (status);
CREATE INDEX IF NOT EXISTS idx_investigations_last_seen  ON investigations (last_seen);
CREATE INDEX IF NOT EXISTS idx_investigations_updated    ON investigations (updated_at);

ALTER TABLE findings ADD COLUMN IF NOT EXISTS investigation_id BIGINT REFERENCES investigations(id);
CREATE INDEX IF NOT EXISTS idx_findings_investigation    ON findings (investigation_id);

CREATE TABLE IF NOT EXISTS investigation_entities (
    id                    BIGSERIAL PRIMARY KEY,
    investigation_id      BIGINT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    indicator_type        TEXT NOT NULL,
    indicator_value       TEXT NOT NULL,
    relationship_type     VARCHAR(100) NOT NULL DEFAULT 'MENTIONED_WITH',
    relationship_strength DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    relationship_status   VARCHAR(30) NOT NULL DEFAULT 'INFERRED',
    source_name           TEXT NOT NULL DEFAULT '',
    evidence              TEXT NOT NULL DEFAULT '',
    first_seen            TIMESTAMPTZ NOT NULL,
    last_seen             TIMESTAMPTZ NOT NULL,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_investigation_entity UNIQUE (investigation_id, indicator_type, indicator_value)
);
CREATE INDEX IF NOT EXISTS idx_investigation_entities_inv ON investigation_entities (investigation_id);
CREATE INDEX IF NOT EXISTS idx_investigation_entities_val ON investigation_entities (indicator_value);

CREATE TABLE IF NOT EXISTS investigation_events (
    id                  BIGSERIAL PRIMARY KEY,
    investigation_id    BIGINT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    event_type          VARCHAR(50) NOT NULL,
    entity_type         TEXT,
    entity_value        TEXT,
    source_name         TEXT NOT NULL DEFAULT '',
    finding_id          BIGINT,
    risk_before         INTEGER,
    risk_after          INTEGER,
    confidence_before   INTEGER,
    confidence_after    INTEGER,
    detail              TEXT NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_investigation_events_inv ON investigation_events (investigation_id, created_at);
"""


def _clamp(value: int, low: int = 0, high: int = 100) -> int:
    return max(low, min(high, value))


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _now() -> datetime:
    return datetime.now(UTC)


def _to_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def _time_min_max(times: list[Any]) -> tuple[datetime | None, datetime | None]:
    first: datetime | None = None
    last: datetime | None = None
    for value in times:
        ts = _to_datetime(value)
        if ts is None:
            continue
        if first is None or ts < first:
            first = ts
        if last is None or ts > last:
            last = ts
    return first, last


def _percent(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return _clamp(round(float(value) * 100))
    except (TypeError, ValueError):
        return None


def _canonical_values(values: list[str]) -> set[str]:
    """Expand defanged/machine variants of a set of indicator values."""
    result: set[str] = set()
    for v in values:
        v = str(v or "").strip().lower()
        if not v:
            continue
        result.add(v)
        machine = v.replace("[.]", ".").replace("[@]", "@").replace("[:]", ":")
        machine = re.sub(r"[\[\](){}]", "", machine)
        if machine != v:
            result.add(machine)
        result.add(v.replace(".", "[.]"))
    return result


# ---------------------------------------------------------------------------
# Pure, unit-testable scoring/analytics functions
# ---------------------------------------------------------------------------


def _group_reasons(reasons: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Group relationship reasons by (lowercased) indicator value.

    An event can contribute several reasons for the same entity (e.g. a
    SAME_INDICATOR confirmation plus an independent-source corroboration);
    ``_upsert_entities`` later picks the strongest so confirmations are never
    silently downgraded by weaker corroborations.
    """
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for reason in reasons:
        grouped[str(reason.get("indicator_value") or "").lower()].append(reason)
    return dict(grouped)


def calculate_story_risk(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Investigation-level risk (0-100) from finding-level risk scores.

    Reuses the existing finding risk scores and keeps the calculation
    explainable by returning every contributor.
    """
    scores = [float(f.get("risk_score") or 0.0) for f in findings if f.get("risk_score") is not None]
    sources = {str(f.get("source_name") or "") for f in findings if f.get("source_name")}
    types = {str(f.get("indicator_type") or "") for f in findings if f.get("indicator_type")}

    base_risk = round(max(scores) * 100) if scores else 0
    multi_source_bonus = min(10, 4 * (len(sources) - 1)) if len(sources) > 1 else 0
    correlation_bonus = min(8, 2 * (len(types) - 1)) if len(types) > 1 else 0
    recency_bonus = _recency_bonus(findings)
    final_risk = _clamp(base_risk + multi_source_bonus + correlation_bonus + recency_bonus)

    return {
        "base_risk": base_risk,
        "multi_source_bonus": multi_source_bonus,
        "correlation_bonus": correlation_bonus,
        "recency_bonus": recency_bonus,
        "final_risk": final_risk,
        "finding_count": len(findings),
        "source_count": len(sources),
        "indicator_type_count": len(types),
    }


def _recency_bonus(findings: list[dict[str, Any]]) -> int:
    _first, last_seen = _time_min_max(
        [f.get("created_at") for f in findings if f.get("created_at")]
    )
    if last_seen is None:
        return 0
    age = _now() - last_seen
    if age <= timedelta(hours=24):
        return 4
    if age <= timedelta(days=7):
        return 2
    return 0


def calculate_story_confidence(
    findings: list[dict[str, Any]],
    relationships: list[dict[str, Any]],
) -> dict[str, Any]:
    """Confidence (0-100) that the story's conclusion is well supported.

    Risk and confidence are deliberately separate: risk is "how dangerous
    does this look", confidence is "how strong is the evidence".
    """
    n_findings = len(findings)
    sources = {str(f.get("source_name") or "") for f in findings if f.get("source_name")}
    n_sources = len(sources)
    n_confirmed = sum(
        1 for r in relationships if str(r.get("relationship_status") or "") == "CONFIRMED"
    )
    provenance = sum(
        1 for f in findings if str(f.get("source_url") or "").strip()
    )
    provenance_ratio = provenance / n_findings if n_findings else 0.0
    strengths = [float(r.get("relationship_strength") or 0.0) for r in relationships]
    avg_strength = sum(strengths) / len(strengths) if strengths else 0.0

    score = 0
    score += min(40, 15 * n_sources)
    score += min(20, 5 * n_confirmed)
    if n_findings >= 2:
        score += 5
    score += round(10 * provenance_ratio)
    score += min(15, round(10 * avg_strength))
    confidence = _clamp(score)

    reasons: list[str] = []
    if n_sources:
        reasons.append(f"{n_sources} independent source(s)")
    if n_confirmed:
        reasons.append(f"{n_confirmed} confirmed direct relationship(s)")
    if n_findings >= 2:
        reasons.append("repeated observations across the window")
    reasons.append(f"provenance recorded for {provenance}/{n_findings} findings")
    reasons.append(f"average relationship strength {avg_strength:.2f}")

    return {
        "confidence_score": confidence,
        "reasons": reasons,
        "independent_sources": n_sources,
        "confirmed_relationships": n_confirmed,
        "provenance_completeness": round(provenance_ratio * 100),
        "average_relationship_strength": round(avg_strength, 3),
    }


def generate_title(entities: list[dict[str, Any]]) -> str:
    """Deterministic, evidence-based investigation title."""
    if not entities:
        return "Investigation"
    primary = max(
        entities,
        key=lambda e: (float(e.get("risk") or 0.0), len(e.get("sources") or [])),
    )
    value = str(primary.get("indicator_value") or primary.get("value") or "")
    ind_type = str(primary.get("indicator_type") or primary.get("type") or "")
    if ind_type == "domain" and value:
        return f"Investigation involving {value}"
    if ind_type in ("ipv4", "ipv6") and value:
        return f"IP infrastructure cluster involving {value}"
    if ind_type == "cve" and value:
        return f"Investigation involving {value}"
    if value:
        return f"Investigation involving {ind_type}:{value}"
    return f"Multi-source investigation ({len(entities)} indicators)"


def build_story_summary(
    *,
    findings: list[dict[str, Any]],
    entities: list[dict[str, Any]],
    relationships: list[dict[str, Any]],
) -> dict[str, Any]:
    """Deterministic, evidence-based summary with a confirmed/potential split."""
    sources = {str(f.get("source_name") or "") for f in findings if f.get("source_name")}
    types = {str(f.get("indicator_type") or "") for f in findings if f.get("indicator_type")}
    first_seen, last_seen = _time_min_max(
        [f.get("created_at") for f in findings if f.get("created_at")]
    )

    sentences: list[str] = []
    if first_seen is not None:
        first_txt = _iso(first_seen)
        last_txt = _iso(last_seen) if last_seen is not None else first_txt
        sentences.append(
            f"The cluster was first observed on {first_txt} and most recently "
            f"observed on {last_txt}."
        )

    confirmed = [r for r in relationships if str(r.get("relationship_status") or "") == "CONFIRMED"]
    potential = [
        r for r in relationships if str(r.get("relationship_status") or "") != "CONFIRMED"
    ]

    return {
        "text": (
            f"This investigation contains {len(findings)} findings across "
            f"{len(types)} indicator type(s) and {len(sources)} source(s). "
            + (" ".join(sentences) if sentences else "")
        ).strip(),
        "confirmed": [
            {
                "statement": f"{r.get('indicator_type')} {r.get('indicator_value')} "
                f"- {r.get('evidence') or r.get('relationship_type', '')}",
                "source": r.get("source_name"),
                "relationship_type": r.get("relationship_type"),
            }
            for r in confirmed[:20]
        ],
        "potential": [
            {
                "statement": f"{r.get('indicator_type')} {r.get('indicator_value')} "
                f"may be related - {r.get('evidence') or r.get('relationship_type', '')}",
                "source": r.get("source_name"),
                "relationship_type": r.get("relationship_type"),
            }
            for r in potential[:20]
        ],
        "finding_count": len(findings),
        "indicator_type_count": len(types),
        "source_count": len(sources),
    }


# ---------------------------------------------------------------------------
# Service
# ---------------------------------------------------------------------------


class ThreatStoryService:
    """Correlates findings into investigations and serves story analytics."""

    def __init__(
        self,
        dsn: str,
        *,
        neo4j_uri: str | None = None,
        neo4j_auth: tuple[str, str] | None = None,
        settings: ThreatStorySettings | None = None,
    ) -> None:
        self._dsn = dsn
        self._cfg = settings or ThreatStorySettings()
        self._neo4j_uri = neo4j_uri or self._cfg.neo4j_uri
        self._neo4j_auth = neo4j_auth or (self._cfg.neo4j_username, self._cfg.neo4j_password)
        self._graph: GraphReader | None = None

    # ------------------------------------------------------------------ #
    # Schema
    # ------------------------------------------------------------------ #

    def init_schema(self) -> None:
        with psycopg.connect(self._dsn) as conn:
            conn.execute(_SCHEMA)
            conn.commit()

    # ------------------------------------------------------------------ #
    # Correlation
    # ------------------------------------------------------------------ #

    def correlate_event(
        self,
        event_id: str,
        *,
        source_name: str,
        source_type: str,
        source_url: str | None,
        collected_at: datetime,
        indicators: list[tuple[str, str]],
        findings: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Correlate one processed event (and its findings) to a story.

        Called from the persistence pipeline after the event's findings are
        written to PostgreSQL and risk-scored. Returns the correlation result
        so callers can log it.
        """
        self.init_schema()
        now = _now()
        inds = [(str(t), str(v)) for t, v in indicators if t and v]
        if not inds:
            return {"correlation_result": "no_indicators", "investigation_id": None}

        rows = self._findings_for_event(event_id)
        if rows and all(r.get("investigation_id") is not None for r in rows):
            inv_id = rows[0]["investigation_id"]
            return {
                "correlation_result": "already_correlated",
                "investigation_id": inv_id,
            }

        window_start = now - timedelta(days=self._cfg.correlation_window_days)
        candidates = self._candidate_investigations(inds, window_start)

        best_id: int | None = None
        best_score = 0.0
        best_reasons: list[dict[str, Any]] = []
        if candidates:
            graph_links = self._graph_links(inds)
            for inv_id in candidates:
                evidence = self._investigation_findings(inv_id, window_start)
                score, reasons = self._score_relationship(
                    inds,
                    source_name=source_name,
                    inv_findings=evidence,
                    graph_links=graph_links,
                )
                if score > best_score:
                    best_id = inv_id
                    best_score = score
                    best_reasons = reasons
            logger.info(
                "threat_story_correlation_started",
                finding_id=None,
                indicator_count=len(inds),
                candidate_investigations=len(candidates),
                correlation_result="attach" if best_score >= self._cfg.merge_threshold else "new",
                investigation_id=best_id,
                relationship_strength=round(best_score, 3),
            )

        if best_id is not None and best_score >= self._cfg.merge_threshold:
            return self._attach_event(
                investigation_id=best_id,
                event_id=event_id,
                inds=inds,
                source_name=source_name,
                source_url=source_url,
                collected_at=collected_at,
                relationship_strength=best_score,
                relationship_reasons=best_reasons,
                window_start=window_start,
            )

        return self._create_story(
            event_id=event_id,
            inds=inds,
            source_name=source_name,
            source_url=source_url,
            collected_at=collected_at,
            window_start=window_start,
        )

    def _findings_for_event(self, event_id: str) -> list[dict[str, Any]]:
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            rows = conn.execute(
                """
                SELECT id, event_id, source_name, source_url, indicator_type,
                       indicator_value, risk_score, confidence, severity, created_at,
                       investigation_id
                FROM findings WHERE event_id = %s ORDER BY id
                """,
                (event_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def _candidate_investigations(
        self, inds: list[tuple[str, str]], window_start: datetime
    ) -> list[int]:
        values = _canonical_values([v for _, v in inds])
        if not values:
            return []
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            rows = conn.execute(
                """
                SELECT DISTINCT f.investigation_id AS investigation_id
                FROM findings f
                WHERE f.created_at >= %s
                  AND f.investigation_id IS NOT NULL
                  AND (f.indicator_value = ANY(%s) OR lower(f.indicator_value) = ANY(%s))
                ORDER BY f.investigation_id
                LIMIT 50
                """,
                (window_start, list(values), list(values)),
            ).fetchall()
        return [int(r["investigation_id"]) for r in rows]

    def _investigation_findings(
        self, investigation_id: int, window_start: datetime
    ) -> list[dict[str, Any]]:
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            rows = conn.execute(
                """
                SELECT id, event_id, source_name, source_url, indicator_type,
                       indicator_value, risk_score, confidence, severity, created_at
                FROM findings
                WHERE investigation_id = %s AND created_at >= %s
                ORDER BY created_at ASC
                LIMIT 500
                """,
                (investigation_id, window_start),
            ).fetchall()
        return [dict(r) for r in rows]

    def _graph_links(self, inds: list[tuple[str, str]]) -> dict[str, set[tuple[str, str]]]:
        """Best-effort Neo4j neighbor lookup. Empty when the graph is down."""
        links: dict[str, set[tuple[str, str]]] = defaultdict(set)
        reader = self._graph_reader()
        if reader is None:
            return dict(links)
        try:
            for _t, v in inds:
                for cve in reader.vulnerabilities_for_indicator(v):
                    links[v.lower()].add(("cve", str(cve)))
                for tech_row in reader.techniques_for_indicator(v):
                    links[v.lower()].add(("attack_pattern", str(tech_row.get("technique_id") or "")))
                for co_row in reader.co_occurring_indicators(v):
                    links[v.lower()].add((str(co_row.get("type") or ""), str(co_row.get("value") or "")))
        except Exception:  # noqa: BLE001 - graph is optional; never break correlation
            logger.warning("threat_story_graph_unavailable")
            return {}
        return dict(links)

    def _graph_reader(self) -> GraphReader | None:
        if self._graph is not None:
            return self._graph
        try:
            self._graph = GraphReader(self._neo4j_uri, auth=self._neo4j_auth)
        except Exception:  # noqa: BLE001 - graph is optional; never break correlation
            logger.warning("threat_story_graph_init_failed")
            return None
        return self._graph

    def close(self) -> None:
        if self._graph is not None:
            with contextlib.suppress(Exception):
                self._graph.close()
            self._graph = None

    def _score_relationship(
        self,
        inds: list[tuple[str, str]],
        *,
        source_name: str,
        inv_findings: list[dict[str, Any]],
        graph_links: dict[str, set[tuple[str, str]]],
    ) -> tuple[float, list[dict[str, Any]]]:
        """Score the strength of the relationship between an event and a story.

        Returns ``(score, reasons)``. ``reasons`` is the explainable list of
        contributions that will be persisted as evidence.
        """
        inv_lower = {str(f.get("indicator_value") or "").lower() for f in inv_findings}
        inv_entities = {
            (str(f.get("indicator_type") or ""), str(f.get("indicator_value") or "").lower())
            for f in inv_findings
        }
        inv_sources = {str(f.get("source_name") or "") for f in inv_findings if f.get("source_name")}
        cfg = self._cfg

        reasons: list[dict[str, Any]] = []
        strong = 0.0
        weak = 0.0
        saw_same_source = False
        saw_same_value = False

        for ind_type, ind_value in inds:
            cv = ind_value.lower()
            if cv in inv_lower:
                strong += cfg.same_indicator_weight
                saw_same_value = True
                reasons.append(
                    {
                        "relationship_type": "SAME_INDICATOR",
                        "weight": cfg.same_indicator_weight,
                        "status": "CONFIRMED",
                        "evidence": f"same canonical indicator {ind_type}:{ind_value} already in investigation",
                        "indicator_type": ind_type,
                        "indicator_value": ind_value,
                    }
                )
                inv_sources_for_value = {
                    str(f.get("source_name") or "")
                    for f in inv_findings
                    if str(f.get("indicator_value") or "").lower() == cv
                }
                if inv_sources_for_value and source_name not in inv_sources_for_value:
                    strong += cfg.source_corroboration_weight
                    reasons.append(
                        {
                            "relationship_type": "APPEARED_IN_SOURCE",
                            "weight": cfg.source_corroboration_weight,
                            "status": "INFERRED",
                            "evidence": (
                                f"{ind_type}:{ind_value} observed by independent source "
                                f"{source_name!r} (already in investigation from "
                                f"{sorted(inv_sources_for_value)[0]!r})"
                            ),
                            "indicator_type": ind_type,
                            "indicator_value": ind_value,
                        }
                    )

            neighbors = graph_links.get(cv, set())
            if neighbors:
                matched = {
                    (t, v) for t, v in neighbors
                    if (t.lower(), v.lower()) in inv_entities
                }
                if matched:
                    strong += cfg.graph_relation_weight
                    reasons.append(
                        {
                            "relationship_type": "ASSOCIATED_WITH",
                            "weight": cfg.graph_relation_weight,
                            "status": "INFERRED",
                            "evidence": f"graph relationship connects {ind_type}:{ind_value} to {sorted(matched)[:3]}",
                            "indicator_type": ind_type,
                            "indicator_value": ind_value,
                        }
                    )

            if ind_type == "cve":
                cve_neighbors = graph_links.get(cv, set())
                if any(t == "cve" and v for t, v in cve_neighbors if v in {f.lower() for f in inv_lower}):
                    strong += cfg.related_cve_weight
                    reasons.append(
                        {
                            "relationship_type": "RELATED_CVE",
                            "weight": cfg.related_cve_weight,
                            "status": "INFERRED",
                            "evidence": f"CVE {ind_value} mapped to a vulnerability related to the investigation",
                            "indicator_type": ind_type,
                            "indicator_value": ind_value,
                        }
                    )

            if inv_sources and source_name in inv_sources:
                saw_same_source = True

        if saw_same_value:
            weak += cfg.time_weight
        if saw_same_source:
            weak += cfg.same_source_weight
        weak += cfg.temporal_weight

        score = min(1.0, strong + min(cfg.weak_cap, weak))
        return score, reasons

    def _create_story(
        self,
        *,
        event_id: str,
        inds: list[tuple[str, str]],
        source_name: str,
        source_url: str | None,
        collected_at: datetime,
        window_start: datetime,
    ) -> dict[str, Any]:
        story_id = self._insert_investigation(title="Investigation")
        attach = self._attach_event(
            investigation_id=story_id,
            event_id=event_id,
            inds=inds,
            source_name=source_name,
            source_url=source_url,
            collected_at=collected_at,
            relationship_strength=0.0,
            relationship_reasons=[],
            window_start=window_start,
            is_new=True,
        )
        logger.info(
            "threat_story_correlation_complete",
            correlation_result="created",
            investigation_id=story_id,
            relationship_strength=0.0,
            confidence=attach.get("overall_confidence"),
        )
        return attach

    def _insert_investigation(self, title: str) -> int:
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute(
                """
                INSERT INTO investigations (title, status, first_seen, last_seen,
                    overall_risk, overall_confidence)
                VALUES (%s, 'ACTIVE', now(), now(), 0, 0)
                RETURNING id
                """,
                (title,),
            ).fetchone()
            conn.commit()
        assert row is not None
        return int(row[0])

    def _attach_event(
        self,
        *,
        investigation_id: int,
        event_id: str,
        inds: list[tuple[str, str]],
        source_name: str,
        source_url: str | None,
        collected_at: datetime,
        relationship_strength: float,
        relationship_reasons: list[dict[str, Any]],
        window_start: datetime,
        is_new: bool = False,
    ) -> dict[str, Any]:
        # All findings matching the event's indicators (within the window),
        # including this event's just-persisted findings and any historical
        # matching findings that should join the same story.
        values = _canonical_values([v for _, v in inds])
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            rows = conn.execute(
                """
                SELECT id, event_id, source_name, source_url, source_type,
                       indicator_type, indicator_value, risk_score, confidence,
                       severity, created_at
                FROM findings
                WHERE created_at >= %s
                  AND (indicator_value = ANY(%s) OR lower(indicator_value) = ANY(%s))
                ORDER BY created_at ASC, id ASC
                """,
                (window_start, list(values), list(values)),
            ).fetchall()
        story_findings = [dict(r) for r in rows]
        if not story_findings:
            # No rows yet (shouldn't happen after persistence) - use the event.
            return {
                "correlation_result": "attached",
                "investigation_id": investigation_id,
                "overall_risk": 0,
                "overall_confidence": 0,
            }

        finding_ids = [int(f["id"]) for f in story_findings]

        # Attach findings to the investigation.
        with psycopg.connect(self._dsn) as conn:
            conn.execute(
                "UPDATE findings SET investigation_id = %s WHERE id = ANY(%s)",
                (investigation_id, finding_ids),
            )
            conn.commit()

        # Recompute aggregates.
        agg = self._story_aggregates(investigation_id)
        risk = calculate_story_risk(story_findings)
        entities = self._entity_rows(story_findings)
        relationships = self._upsert_entities(
            investigation_id,
            entities,
            inds,
            source_name=source_name,
            reasons_by_value=_group_reasons(relationship_reasons),
            is_new=is_new,
        )
        confidence = calculate_story_confidence(story_findings, relationships)

        with psycopg.connect(self._dsn) as conn:
            conn.execute(
                """
                UPDATE investigations
                SET status = 'ACTIVE',
                    first_seen = %s,
                    last_seen = %s,
                    overall_risk = %s,
                    overall_confidence = %s,
                    updated_at = now()
                WHERE id = %s
                """,
                (
                    agg["first_seen"],
                    agg["last_seen"],
                    risk["final_risk"],
                    confidence["confidence_score"],
                    investigation_id,
                ),
            )
            conn.commit()

        self._insert_events(
            investigation_id,
            event_id=event_id,
            inds=inds,
            source_name=source_name,
            finding_ids=finding_ids,
            is_new=is_new,
            risk_before=None,
            risk_after=risk["final_risk"],
        )

        self._retitle_if_needed(investigation_id, entities)

        return {
            "correlation_result": "created" if is_new else "attached",
            "investigation_id": investigation_id,
            "overall_risk": risk["final_risk"],
            "overall_confidence": confidence["confidence_score"],
            "relationship_strength": round(relationship_strength, 3),
        }

    def _story_aggregates(self, investigation_id: int) -> dict[str, Any]:
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            row = conn.execute(
                """
                SELECT count(*) AS finding_count,
                       count(DISTINCT (indicator_type, indicator_value)) AS entity_count,
                       count(DISTINCT source_name) AS source_count,
                       min(created_at) AS first_seen,
                       max(created_at) AS last_seen
                FROM findings WHERE investigation_id = %s
                """,
                (investigation_id,),
            ).fetchone()
        assert row is not None
        return dict(row)

    def _entity_rows(self, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for f in findings:
            key = (str(f.get("indicator_type") or ""), str(f.get("indicator_value") or ""))
            grouped[key].append(f)
        rows: list[dict[str, Any]] = []
        for (ind_type, ind_value), items in grouped.items():
            risk = max((float(x.get("risk_score") or 0.0) for x in items), default=0.0)
            sources = sorted({str(x.get("source_name") or "") for x in items if x.get("source_name")})
            first_seen, last_seen = _time_min_max(
                [x.get("created_at") for x in items if x.get("created_at")]
            )
            rows.append(
                {
                    "indicator_type": ind_type,
                    "indicator_value": ind_value,
                    "risk": risk,
                    "first_seen": first_seen,
                    "last_seen": last_seen,
                    "source_count": len(sources),
                    "sources": sources,
                    "finding_count": len(items),
                }
            )
        return rows

    def _upsert_entities(
        self,
        investigation_id: int,
        entities: list[dict[str, Any]],
        inds: list[tuple[str, str]],
        *,
        source_name: str,
        reasons_by_value: dict[str, list[dict[str, Any]]],
        is_new: bool,
    ) -> list[dict[str, Any]]:
        """Persist one entity row per indicator, with relationship evidence."""
        incoming = {(t.lower(), v.lower()) for t, v in inds}
        rows: list[dict[str, Any]] = []
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            for ent in entities:
                ind_type = ent["indicator_type"]
                ind_value = ent["indicator_value"]
                candidates = reasons_by_value.get(ind_value.lower()) or []
                reason = (
                    max(
                        candidates,
                        key=lambda r: (
                            float(r.get("weight") or 0.0),
                            _STATUS_PRIORITY.get(str(r.get("status") or ""), 0),
                        ),
                    )
                    if candidates
                    else {}
                )
                if is_new:
                    if (ind_type.lower(), ind_value.lower()) == _primary(incoming, entities):
                        rel_type, status = "SAME_INDICATOR", "CONFIRMED"
                    else:
                        rel_type, status = "MENTIONED_WITH", "INFERRED"
                    strength = 0.0 if rel_type == "MENTIONED_WITH" else 1.0
                    evidence = (
                        "defining entity of the investigation"
                        if rel_type == "SAME_INDICATOR"
                        else f"co-observed with the investigation seed in event(s) reported by {source_name}"
                    )
                else:
                    rel_type = str(reason.get("relationship_type") or "MENTIONED_WITH")
                    status = str(reason.get("status") or "INFERRED")
                    strength = float(reason.get("weight") or 0.0)
                    evidence = str(reason.get("evidence") or f"related via {rel_type}")
                conn.execute(
                    """
                    INSERT INTO investigation_entities
                        (investigation_id, indicator_type, indicator_value,
                         relationship_type, relationship_strength, relationship_status,
                         source_name, evidence, first_seen, last_seen)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (investigation_id, indicator_type, indicator_value)
                    DO UPDATE SET relationship_strength = EXCLUDED.relationship_strength,
                                  relationship_status = EXCLUDED.relationship_status,
                                  relationship_type = EXCLUDED.relationship_type,
                                  source_name = EXCLUDED.source_name,
                                  evidence = EXCLUDED.evidence,
                                  last_seen = EXCLUDED.last_seen
                    """,
                    (
                        investigation_id,
                        ind_type,
                        ind_value,
                        rel_type,
                        strength,
                        status,
                        source_name,
                        evidence,
                        ent["first_seen"] or _now(),
                        ent["last_seen"] or _now(),
                    ),
                )
                rows.append(
                    {
                        "indicator_type": ind_type,
                        "indicator_value": ind_value,
                        "relationship_type": rel_type,
                        "relationship_strength": strength,
                        "relationship_status": status,
                        "source_name": source_name,
                        "evidence": evidence,
                        "first_seen": ent["first_seen"],
                        "last_seen": ent["last_seen"],
                    }
                )
            conn.commit()
        return rows

    def _insert_events(
        self,
        investigation_id: int,
        *,
        event_id: str,
        inds: list[tuple[str, str]],
        source_name: str,
        finding_ids: list[int],
        is_new: bool,
        risk_before: int | None,
        risk_after: int,
    ) -> None:
        with psycopg.connect(self._dsn) as conn:
            if is_new:
                conn.execute(
                    """
                    INSERT INTO investigation_events
                        (investigation_id, event_type, entity_type, entity_value,
                         source_name, finding_id, risk_after, detail, created_at)
                    VALUES (%s, 'story_created', NULL, NULL, %s, NULL, %s, %s, %s)
                    """,
                    (investigation_id, source_name, risk_after, f"story created from event {event_id}", _now()),
                )
            for (ind_type, ind_value) in inds:
                conn.execute(
                    """
                    INSERT INTO investigation_events
                        (investigation_id, event_type, entity_type, entity_value,
                         source_name, finding_id, risk_after, detail, created_at)
                    VALUES (%s, 'finding_observed', %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        investigation_id,
                        ind_type,
                        ind_value,
                        source_name,
                        finding_ids[0] if finding_ids else None,
                        risk_after,
                        f"observed via event {event_id}",
                        _now(),
                    ),
                )
            if risk_before is not None and risk_before != risk_after:
                conn.execute(
                    """
                    INSERT INTO investigation_events
                        (investigation_id, event_type, risk_before, risk_after, detail, created_at)
                    VALUES (%s, 'risk_changed', %s, %s, %s, %s)
                    """,
                    (investigation_id, risk_before, risk_after, f"risk changed {risk_before} -> {risk_after}", _now()),
                )
            conn.commit()

    def _retitle_if_needed(self, investigation_id: int, entities: list[dict[str, Any]]) -> None:
        title = generate_title(entities)
        with psycopg.connect(self._dsn) as conn:
            conn.execute(
                "UPDATE investigations SET title = %s, updated_at = now() WHERE id = %s",
                (title, investigation_id),
            )
            conn.commit()

    # ------------------------------------------------------------------ #
    # Reconciliation of pre-existing findings
    # ------------------------------------------------------------------ #

    def reconcile_window(self, hours: int | None = None) -> dict[str, Any]:
        """Correlate existing findings that have no investigation yet.

        Groups unassigned findings in the window by event and runs the same
        correlation path, so findings that predate this feature join stories.
        Idempotent and bounded by ``reconcile_limit``.
        """
        self.init_schema()
        hours = hours or self._cfg.correlation_window_days * 24
        since = _now() - timedelta(hours=hours)
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            rows = conn.execute(
                """
                SELECT id, event_id, source_name, source_type, source_url,
                       indicator_type, indicator_value, risk_score, confidence,
                       severity, created_at, investigation_id
                FROM findings
                WHERE investigation_id IS NULL AND created_at >= %s
                ORDER BY created_at ASC, id ASC
                LIMIT %s
                """,
                (since, self._cfg.reconcile_limit),
            ).fetchall()
        findings = [dict(r) for r in rows]

        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for f in findings:
            grouped[str(f["event_id"])].append(f)

        results = {"events": 0, "findings": len(findings), "created": 0, "attached": 0}
        for event_id, items in grouped.items():
            source = items[0]
            try:
                outcome = self.correlate_event(
                    event_id,
                    source_name=str(source.get("source_name") or ""),
                    source_type=str(source.get("source_type") or ""),
                    source_url=source.get("source_url"),
                    collected_at=source.get("created_at") or _now(),
                    indicators=[(str(i.get("indicator_type") or ""), str(i.get("indicator_value") or "")) for i in items],
                    findings=items,
                )
            except Exception:
                logger.exception("threat_story_reconcile_event_failed", event_id=event_id)
                continue
            results["events"] += 1
            if outcome.get("correlation_result") == "created":
                results["created"] += 1
            elif outcome.get("correlation_result") in ("attached", "already_correlated"):
                results["attached"] += 1
        return results

    # ------------------------------------------------------------------ #
    # Read APIs
    # ------------------------------------------------------------------ #

    def list_investigations(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        status: str | None = None,
        min_risk: int | None = None,
        max_risk: int | None = None,
        search: str | None = None,
        source: str | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
    ) -> dict[str, Any]:
        self.init_schema()
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("i.status = %s")
            params.append(status.upper())
        if min_risk is not None:
            clauses.append("i.overall_risk >= %s")
            params.append(min_risk)
        if max_risk is not None:
            clauses.append("i.overall_risk <= %s")
            params.append(max_risk)
        if search:
            clauses.append("i.title ILIKE %s ESCAPE '\\'")
            params.append(f"%{search}%")
        if date_from:
            clauses.append("i.last_seen >= %s")
            params.append(date_from)
        if date_to:
            clauses.append("i.last_seen <= %s")
            params.append(date_to)
        if source:
            clauses.append(
                "i.id IN (SELECT DISTINCT f.investigation_id FROM findings f "
                "WHERE f.investigation_id IS NOT NULL AND f.source_name = %s)"
            )
            params.append(source)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            count_row = conn.execute(
                f"SELECT count(*) AS count FROM investigations i {where}", params
            ).fetchone()
            rows = conn.execute(
                f"""
                SELECT i.id, i.title, i.status, i.first_seen, i.last_seen,
                       i.overall_risk, i.overall_confidence, i.created_at, i.updated_at,
                       (SELECT count(*) FROM findings f WHERE f.investigation_id = i.id) AS finding_count,
                       (SELECT count(DISTINCT (f.indicator_type, f.indicator_value))
                          FROM findings f WHERE f.investigation_id = i.id) AS entity_count,
                       (SELECT count(DISTINCT f.source_name)
                          FROM findings f WHERE f.investigation_id = i.id) AS source_count
                FROM investigations i
                {where}
                ORDER BY i.overall_risk DESC NULLS LAST,
                         i.overall_confidence DESC NULLS LAST,
                         i.last_seen DESC NULLS LAST
                LIMIT %s OFFSET %s
                """,
                [*params, limit, offset],
            ).fetchall()
        assert count_row is not None
        return {
            "count": int(count_row["count"]),
            "items": [_investigation_card(r) for r in rows],
        }

    def active_stories(self, limit: int = 5) -> list[dict[str, Any]]:
        self.init_schema()
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            rows = conn.execute(
                """
                SELECT i.id, i.title, i.status, i.first_seen, i.last_seen,
                       i.overall_risk, i.overall_confidence,
                       (SELECT count(*) FROM findings f WHERE f.investigation_id = i.id) AS finding_count,
                       (SELECT count(DISTINCT (f.indicator_type, f.indicator_value))
                          FROM findings f WHERE f.investigation_id = i.id) AS entity_count,
                       (SELECT count(DISTINCT f.source_name)
                          FROM findings f WHERE f.investigation_id = i.id) AS source_count
                FROM investigations i
                WHERE i.status = 'ACTIVE' AND i.last_seen IS NOT NULL
                ORDER BY i.overall_risk DESC NULLS LAST,
                         i.overall_confidence DESC NULLS LAST,
                         i.last_seen DESC NULLS LAST
                LIMIT %s
                """,
                (limit,),
            ).fetchall()
        return [_investigation_card(r) for r in rows]

    def get_investigation(self, investigation_id: int) -> dict[str, Any] | None:
        self.init_schema()
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            row = conn.execute(
                """
                SELECT i.id, i.title, i.status, i.first_seen, i.last_seen,
                       i.overall_risk, i.overall_confidence, i.created_at, i.updated_at,
                       (SELECT count(*) FROM findings f WHERE f.investigation_id = i.id) AS finding_count,
                       (SELECT count(DISTINCT (f.indicator_type, f.indicator_value))
                          FROM findings f WHERE f.investigation_id = i.id) AS entity_count,
                       (SELECT count(DISTINCT f.source_name)
                          FROM findings f WHERE f.investigation_id = i.id) AS source_count
                FROM investigations i
                WHERE i.id = %s
                """,
                (investigation_id,),
            ).fetchone()
            if not row:
                return None
            story = dict(row)
            entities = conn.execute(
                """
                SELECT indicator_type, indicator_value,
                       max(risk_score) AS risk,
                       min(created_at) AS first_seen,
                       max(created_at) AS last_seen,
                       count(*) AS finding_count,
                       count(DISTINCT source_name) AS source_count,
                       array_agg(DISTINCT source_name) AS sources
                FROM findings WHERE investigation_id = %s
                GROUP BY indicator_type, indicator_value
                ORDER BY max(risk_score) DESC
                """,
                (investigation_id,),
            ).fetchall()
            findings = conn.execute(
                """
                SELECT id, event_id, source_name, source_type, source_url,
                       indicator_type, indicator_value, risk_score, confidence,
                       severity, created_at
                FROM findings WHERE investigation_id = %s
                ORDER BY created_at ASC
                LIMIT 200
                """,
                (investigation_id,),
            ).fetchall()
            relationships = conn.execute(
                """
                SELECT indicator_type, indicator_value, relationship_type,
                       relationship_strength, relationship_status, source_name,
                       evidence, first_seen, last_seen
                FROM investigation_entities
                WHERE investigation_id = %s
                ORDER BY relationship_strength DESC, indicator_value
                """,
                (investigation_id,),
            ).fetchall()

        entity_list = [_entity_card(e) for e in entities]
        finding_list = [_provenance(f) for f in findings]
        relationship_list = [_relationship(r) for r in relationships]
        summary = build_story_summary(
            findings=finding_list,
            entities=entity_list,
            relationships=relationship_list,
        )
        confidence = calculate_story_confidence(finding_list, relationship_list)
        return {
            "id": story["id"],
            "title": story["title"],
            "status": story["status"],
            "first_seen": _iso(story["first_seen"]),
            "last_seen": _iso(story["last_seen"]),
            "overall_risk": story["overall_risk"],
            "overall_confidence": story["overall_confidence"],
            "finding_count": int(story["finding_count"]),
            "entity_count": int(story["entity_count"]),
            "source_count": int(story["source_count"]),
            "created_at": _iso(story["created_at"]),
            "updated_at": _iso(story["updated_at"]),
            "summary": summary,
            "entities": entity_list,
            "evidence": relationship_list,
            "findings": finding_list,
            "risk_explanation": calculate_story_risk(finding_list),
            "confidence_explanation": confidence,
        }

    def get_timeline(self, investigation_id: int) -> dict[str, Any]:
        self.init_schema()
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            rows = conn.execute(
                """
                SELECT id, event_type, entity_type, entity_value, source_name,
                       finding_id, risk_before, risk_after, confidence_before,
                       confidence_after, detail, created_at
                FROM investigation_events
                WHERE investigation_id = %s
                ORDER BY created_at ASC, id ASC
                """,
                (investigation_id,),
            ).fetchall()
        return {
            "investigation_id": investigation_id,
            "events": [_timeline_event(r) for r in rows],
        }

    def get_entities(self, investigation_id: int) -> dict[str, Any]:
        self.init_schema()
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            rows = conn.execute(
                """
                SELECT indicator_type, indicator_value,
                       max(risk_score) AS risk,
                       min(created_at) AS first_seen,
                       max(created_at) AS last_seen,
                       count(*) AS finding_count,
                       count(DISTINCT source_name) AS source_count,
                       array_agg(DISTINCT source_name) AS sources
                FROM findings WHERE investigation_id = %s
                GROUP BY indicator_type, indicator_value
                ORDER BY max(risk_score) DESC
                """,
                (investigation_id,),
            ).fetchall()
        return {
            "investigation_id": investigation_id,
            "entities": [_entity_card(r) for r in rows],
        }

    def get_evidence(self, investigation_id: int) -> dict[str, Any]:
        self.init_schema()
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            rows = conn.execute(
                """
                SELECT indicator_type, indicator_value, relationship_type,
                       relationship_strength, relationship_status, source_name,
                       evidence, first_seen, last_seen
                FROM investigation_entities
                WHERE investigation_id = %s
                ORDER BY relationship_strength DESC, indicator_value
                """,
                (investigation_id,),
            ).fetchall()
        return {
            "investigation_id": investigation_id,
            "evidence": [_relationship(r) for r in rows],
        }

    def get_graph(self, investigation_id: int) -> dict[str, Any]:
        """Graph-backed relationships for the story entities.

        Uses the existing Neo4j reader and degrades gracefully: when the
        graph is unreachable the story still works from PostgreSQL evidence.
        """
        self.init_schema()
        detail = self.get_investigation(investigation_id)
        if detail is None:
            return {"investigation_id": investigation_id, "available": False,
                    "note": "investigation not found", "nodes": [], "edges": []}
        entities = detail["entities"]

        reader = self._graph_reader()
        if reader is None:
            return {
                "investigation_id": investigation_id,
                "available": False,
                "note": "Graph enrichment unavailable. Showing evidence from stored findings.",
                "nodes": [],
                "edges": [],
            }

        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []
        seen_nodes: set[str] = set()
        try:
            for ent in entities:
                value = str(ent["indicator_value"])
                key = f"indicator:{value}"
                if key not in seen_nodes:
                    seen_nodes.add(key)
                    nodes.append(
                        {
                            "id": key,
                            "label": value,
                            "type": str(ent["indicator_type"]),
                            "risk": ent["risk"],
                            "kind": "indicator",
                        }
                    )
                for row in reader.events_for_indicator(value):
                    event_id = str(row.get("event_id") or "")
                    ekey = f"event:{event_id}"
                    if ekey not in seen_nodes:
                        seen_nodes.add(ekey)
                        nodes.append(
                            {"id": ekey, "label": event_id, "type": "event", "kind": "event",
                             "source": str(row.get("source_name") or "")}
                        )
                    edges.append(
                        {
                            "from": key, "to": ekey, "relationship": "CONTAINS",
                            "confidence": "CONFIRMED",
                            "source": str(row.get("source_name") or ""),
                            "evidence": f"event {event_id} contains {value}",
                        }
                    )
                for name in reader.sources_for_indicator(value):
                    skey = f"source:{name}"
                    if skey not in seen_nodes:
                        seen_nodes.add(skey)
                        nodes.append({"id": skey, "label": name, "type": "source", "kind": "source"})
                    edges.append(
                        {
                            "from": key, "to": skey, "relationship": "APPEARED_IN_SOURCE",
                            "confidence": "CONFIRMED",
                            "source": name,
                            "evidence": f"{value} reported by {name}",
                        }
                    )
                for cve in reader.vulnerabilities_for_indicator(value):
                    ckey = f"cve:{cve}"
                    if ckey not in seen_nodes:
                        seen_nodes.add(ckey)
                        nodes.append({"id": ckey, "label": cve, "type": "cve", "kind": "vulnerability"})
                    edges.append(
                        {
                            "from": key, "to": ckey, "relationship": "MAPPED_TO",
                            "confidence": "CONFIRMED",
                            "source": "NVD",
                            "evidence": f"{value} mapped to {cve}",
                        }
                    )
                for row in reader.techniques_for_indicator(value):
                    tid = str(row.get("technique_id") or "")
                    tkey = f"technique:{tid}"
                    if tkey not in seen_nodes:
                        seen_nodes.add(tkey)
                        nodes.append(
                            {"id": tkey, "label": str(row.get("name") or tid), "type": "attack_pattern", "kind": "technique"}
                        )
                    edges.append(
                        {
                            "from": key, "to": tkey, "relationship": "MAPPED_TO",
                            "confidence": "CONFIRMED",
                            "source": "MITRE",
                            "evidence": f"{value} mapped to technique {tid}",
                        }
                    )
                for row in reader.co_occurring_indicators(value):
                    other = str(row.get("value") or "")
                    if not other or other == value:
                        continue
                    okey = f"indicator:{other}"
                    if okey not in seen_nodes:
                        seen_nodes.add(okey)
                        nodes.append(
                            {"id": okey, "label": other, "type": str(row.get("type") or ""), "kind": "indicator"}
                        )
                    edges.append(
                        {
                            "from": key, "to": okey, "relationship": "ASSOCIATED_WITH",
                            "confidence": "INFERRED",
                            "source": "graph:co-occurrence",
                            "evidence": f"{value} co-occurred with {other} in {int(row.get('event_count') or 0)} event(s)",
                        }
                    )
        except Exception:  # noqa: BLE001 - graph is optional; degrade gracefully
            logger.warning("threat_story_graph_read_failed")
            return {
                "investigation_id": investigation_id,
                "available": False,
                "note": "Graph enrichment unavailable. Showing evidence from stored findings.",
                "nodes": [],
                "edges": [],
            }

        return {
            "investigation_id": investigation_id,
            "available": True,
            "note": "Graph relationships sourced from Neo4j (CONTAINS / REPORTED_BY / MAPPED_TO / co-occurrence).",
            "nodes": nodes,
            "edges": edges,
        }


def _primary(incoming: set[tuple[str, str]], entities: list[dict[str, Any]]) -> tuple[str, str]:
    """Pick the highest-risk incoming entity as the story seed."""
    for ent in sorted(
        entities,
        key=lambda e: (float(e.get("risk") or 0.0), len(e.get("sources") or [])),
        reverse=True,
    ):
        key = (str(ent.get("indicator_type") or "").lower(), str(ent.get("indicator_value") or "").lower())
        if key in incoming:
            return key
    return sorted(incoming)[0] if incoming else ("", "")


def _investigation_card(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "title": str(row["title"]),
        "status": str(row.get("status") or "ACTIVE"),
        "first_seen": _iso(row.get("first_seen")),
        "last_seen": _iso(row.get("last_seen")),
        "overall_risk": row.get("overall_risk"),
        "overall_confidence": row.get("overall_confidence"),
        "created_at": _iso(row.get("created_at")),
        "updated_at": _iso(row.get("updated_at")),
        "finding_count": int(row.get("finding_count") or 0),
        "entity_count": int(row.get("entity_count") or 0),
        "source_count": int(row.get("source_count") or 0),
    }


def _entity_card(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "indicator_type": str(row.get("indicator_type") or ""),
        "indicator_value": str(row.get("indicator_value") or ""),
        "risk": _percent(row.get("risk")),
        "first_seen": _iso(row.get("first_seen")),
        "last_seen": _iso(row.get("last_seen")),
        "source_count": int(row.get("source_count") or 0),
        "sources": list(row.get("sources") or []),
        "finding_count": int(row.get("finding_count") or 0),
    }


def _relationship(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "indicator_type": str(row.get("indicator_type") or ""),
        "indicator_value": str(row.get("indicator_value") or ""),
        "relationship_type": str(row.get("relationship_type") or "MENTIONED_WITH"),
        "relationship_strength": round(float(row.get("relationship_strength") or 0.0), 3),
        "relationship_status": str(row.get("relationship_status") or "INFERRED"),
        "source_name": str(row.get("source_name") or ""),
        "evidence": str(row.get("evidence") or ""),
        "first_seen": _iso(row.get("first_seen")),
        "last_seen": _iso(row.get("last_seen")),
    }


def _provenance(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "finding_id": int(row["id"]),
        "event_id": str(row.get("event_id") or ""),
        "source_name": str(row.get("source_name") or ""),
        "source_type": str(row.get("source_type") or ""),
        "source_url": row.get("source_url"),
        "indicator_type": str(row.get("indicator_type") or ""),
        "indicator_value": str(row.get("indicator_value") or ""),
        "risk_score": _percent(row.get("risk_score")),
        "confidence": _percent(row.get("confidence")),
        "severity": str(row.get("severity") or "low"),
        "observed_at": _iso(row.get("created_at")),
    }


def _timeline_event(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "event_type": str(row.get("event_type") or ""),
        "entity_type": row.get("entity_type"),
        "entity_value": row.get("entity_value"),
        "source_name": str(row.get("source_name") or ""),
        "finding_id": row.get("finding_id"),
        "risk_before": row.get("risk_before"),
        "risk_after": row.get("risk_after"),
        "confidence_before": row.get("confidence_before"),
        "confidence_after": row.get("confidence_after"),
        "detail": str(row.get("detail") or ""),
        "created_at": _iso(row.get("created_at")),
    }


__all__ = [
    "ThreatStoryService",
    "ThreatStorySettings",
    "build_story_summary",
    "calculate_story_confidence",
    "calculate_story_risk",
    "generate_title",
]