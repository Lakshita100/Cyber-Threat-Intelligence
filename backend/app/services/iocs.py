"""IOC search and investigation detail (Level 5).

Searches persisted findings by IOC value, defang-aware, and aggregates all
evidence for a single IOC into an investigation view: type, risk, severity,
sources, confidence, first/last seen, and related findings. Correlation with
the semantic graph is merged when the graph is reachable and degrades
gracefully otherwise (the UI distinguishes direct evidence from derived
correlation).
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from datetime import datetime
from typing import Any

import psycopg
from psycopg.rows import dict_row

from app.sharing.defang import machine_readable

# ---------------------------------------------------------------------------
# Type taxonomy. ``TYPE_ORDER`` is the canonical presentation order used by
# the UI quick filters. ``HASH_TYPES`` groups storage-level hash families
# (sha1/sha256/md5/...) behind the analyst-facing "hash" type.
# ---------------------------------------------------------------------------
TYPE_ORDER = ("ipv4", "ipv6", "domain", "url", "hash", "email", "cve", "onion")
HASH_TYPES = ("sha1", "sha256", "sha512", "md5", "md4")

_TYPE_ALIASES = {
    "ip": ("ipv4", "ipv6"),
    "hash": HASH_TYPES,
    "hashes": HASH_TYPES,
}


def expand_types(indicator_type: str | None) -> tuple[str, ...] | None:
    """Expand an analyst-facing type filter to storage-level indicator types."""
    if not indicator_type:
        return None
    key = indicator_type.strip().lower()
    if key in _TYPE_ALIASES:
        return _TYPE_ALIASES[key]
    return (key,)


def display_type(indicator_type: str) -> str:
    """Map a storage-level indicator type to its analyst-facing category."""
    t = indicator_type.strip().lower()
    if t in HASH_TYPES:
        return "hash"
    return t


# ---------------------------------------------------------------------------
# Defang-aware normalization + IOC type detection
# ---------------------------------------------------------------------------

_HXXP_RE = re.compile(r"\bhxxps?://", re.IGNORECASE)
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_CVE_RE = re.compile(r"^cve-\d{4}-\d{4,}$")
_MD5_RE = re.compile(r"^[0-9a-f]{32}$")
_SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_IPV6_RE = re.compile(r"^[0-9a-fA-F:]+(:[0-9a-fA-F:]+)+$")


def defang_to_machine(value: str) -> str:
    """Convert any common defanged representation to machine-readable form.

    Handles ``[.]``/``(.)``/``{.}``, ``[@]``/``[at]``/``(at)``,
    ``[:]``/``(:)``, ``hxxp``/``hxxps`` URL schemes and residual brackets.
    """
    v = value.strip().lower()
    v = _HXXP_RE.sub(lambda m: "https://" if m.group(0).startswith("hxxps") else "http://", v)
    v = v.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    v = v.replace("[:]", ":").replace("(:)", ":")
    v = v.replace("[@]", "@").replace("[at]", "@").replace("(at)", "@")
    v = re.sub(r"[\[\](){}]", "", v)
    return v


def normalize_indicator(value: str, type_: str | None = None) -> str:
    """Return the machine-readable form of a search value."""
    machine = defang_to_machine(value)
    if not type_:
        return machine
    return machine_readable(machine, type_)


def match_candidates(query: str) -> set[str]:
    """Build defang-aware LIKE candidates for a query string."""
    q = query.strip().lower()
    if not q:
        return set()
    machine = defang_to_machine(q)
    cands = {c for c in (q, machine) if c}
    cands.add(machine.replace(".", "[.]"))
    cands.add(machine.replace("@", "[@]"))
    cands.add(machine.replace(":", "[:]"))
    cands.add(machine.replace(".", "[.]").replace("@", "[@]").replace(":", "[:]"))
    if "://" in machine:
        host = machine.split("://", 1)[1].split("/", 1)[0]
        cands.add(host)
        cands.add(host.replace(".", "[.]"))
    return cands


def detect_type(value: str) -> str | None:
    """Guess the analyst-facing IOC type from an input value."""
    machine = defang_to_machine(value)
    if _IPV4_RE.match(machine):
        return "ipv4"
    if "@" in machine:
        return "email"
    if _CVE_RE.match(machine):
        return "cve"
    if _MD5_RE.match(machine) or _SHA1_RE.match(machine) or _SHA256_RE.match(machine):
        return "hash"
    if _IPV6_RE.match(machine) and ":" in machine:
        return "ipv6"
    if machine.startswith("http://") or machine.startswith("https://") or machine.startswith("www."):
        return "url"
    if machine.endswith(".onion"):
        return "onion"
    if "." in machine or "/" in machine:
        return "domain"
    return None


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


_FINDING_COLS = (
    "id, event_id, source_name, source_type, source_url, record_id, "
    "indicator_type, indicator_value, defanged, confidence, enrichment, "
    "risk_score, severity, created_at"
)


class IOCSearch:
    """Search + aggregation over persisted findings for a given IOC value."""

    def __init__(self, dsn: str) -> None:
        self._dsn = dsn

    def search(
        self,
        query: str,
        *,
        indicator_type: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        types = expand_types(indicator_type)
        q = (query or "").strip().lower()
        detected = detect_type(q) if q else None

        if not q and types:
            # Browse mode: an analyst clicked a quick-filter pill with no
            # query, so surface the top IOCs of that type.
            return self._browse(types, limit=limit, offset=offset)

        if not q:
            return {"count": 0, "items": [], "detected_type": None, "normalized": ""}

        # Defang-aware: expand the raw query plus its normalized form into
        # match candidates so plain (9.9.9.9) and defanged (9[.]9[.]9[.]9)
        # queries both match stored defanged values.
        candidates = {c for c in match_candidates(q) if c}
        clauses: list[str] = []
        params: list[Any] = []
        if types:
            clauses.append("indicator_type = ANY(%s)")
            params.append(list(types))
        value_clauses: list[str] = []
        for c in candidates:
            value_clauses.append("indicator_value ILIKE %s ESCAPE '\\'")
            params.append(f"%{_escape_like(c)}%")
        if value_clauses:
            clauses.append("(" + " OR ".join(value_clauses) + ")")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        count_params = list(params)
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            count = conn.execute(
                f"SELECT count(*) AS c FROM findings {where}", count_params
            ).fetchone()
            assert count is not None
            rows = conn.execute(
                f"""
                SELECT {_FINDING_COLS}
                FROM findings
                {where}
                ORDER BY created_at DESC, id DESC
                LIMIT %s OFFSET %s
                """,
                [*params, limit, offset],
            ).fetchall()
        return {
            "count": int(count["c"]),
            "items": [_row(r) for r in rows],
            "detected_type": detected,
            "normalized": defang_to_machine(q),
        }

    def _browse(
        self, types: tuple[str, ...], *, limit: int, offset: int
    ) -> dict[str, Any]:
        """List one finding row per distinct IOC of the given type(s)."""
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            count = conn.execute(
                "SELECT count(DISTINCT (indicator_type, indicator_value)) AS c "
                "FROM findings WHERE indicator_type = ANY(%s)",
                (list(types),),
            ).fetchone()
            assert count is not None
            rows = conn.execute(
                f"""
                SELECT DISTINCT ON (indicator_type, indicator_value)
                    {_FINDING_COLS}
                FROM findings
                WHERE indicator_type = ANY(%s)
                ORDER BY indicator_type, indicator_value, risk_score DESC, created_at DESC
                LIMIT %s OFFSET %s
                """,
                [list(types), limit, offset],
            ).fetchall()
        return {
            "count": int(count["c"]),
            "items": [_row(r) for r in rows],
            "detected_type": types[0] if len(types) == 1 else None,
            "normalized": "",
        }

    def stats(self) -> dict[str, Any]:
        """Aggregate real IOC counts, per-type examples and recent activity."""
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            total_row = conn.execute(
                "SELECT count(DISTINCT (indicator_type, indicator_value)) AS c FROM findings"
            ).fetchone()
            findings_row = conn.execute("SELECT count(*) AS c FROM findings").fetchone()
            rows = conn.execute(
                """
                SELECT indicator_type, indicator_value, risk_score, severity,
                       source_name, created_at
                FROM findings
                """
            ).fetchall()
            assert total_row is not None
            assert findings_row is not None

        by_storage: dict[str, list[dict[str, Any]]] = defaultdict(list)
        by_ioc: dict[tuple[str, str], dict[str, Any]] = {}
        for r in rows:
            by_storage[r["indicator_type"]].append(r)
            key = (r["indicator_type"], r["indicator_value"])
            agg = by_ioc.setdefault(
                key,
                {
                    "type": r["indicator_type"],
                    "value": r["indicator_value"],
                    "occurrences": 0,
                    "risk_scores": [],
                    "severities": [],
                    "sources": set(),
                    "last_seen": None,
                },
            )
            agg["occurrences"] += 1
            if r["risk_score"] is not None:
                agg["risk_scores"].append(float(r["risk_score"]))
            if r["severity"]:
                agg["severities"].append(str(r["severity"]))
            if r["source_name"]:
                agg["sources"].add(str(r["source_name"]))
            if r["created_at"] and (
                agg["last_seen"] is None or r["created_at"] > agg["last_seen"]
            ):
                agg["last_seen"] = r["created_at"]

        by_type: list[dict[str, Any]] = []
        for display in TYPE_ORDER:
            if display == "hash":
                grouped = [
                    v for k, v in by_ioc.items() if display_type(k[0]) == "hash"
                ]
            else:
                grouped = [v for k, v in by_ioc.items() if display_type(k[0]) == display]
            if not grouped:
                continue
            examples: list[str] = []
            seen: set[str] = set()
            for v in sorted(
                grouped,
                key=lambda v: (max(v["risk_scores"]) if v["risk_scores"] else 0.0, v["occurrences"], v["last_seen"] or datetime.min),
                reverse=True,
            ):
                if not _example_valid(display, v["value"]):
                    continue
                machine = defang_to_machine(v["value"])
                if machine in seen:
                    continue
                seen.add(machine)
                examples.append(v["value"])
                if len(examples) >= 4:
                    break
            by_type.append(
                {
                    "type": display,
                    "count": len(grouped),
                    "examples": examples,
                }
            )

        recent = sorted(
            by_ioc.values(),
            key=lambda v: v["last_seen"] or datetime.min,
            reverse=True,
        )[:10]
        recent_items = []
        for agg in recent:
            max_risk = max(agg["risk_scores"]) if agg["risk_scores"] else None
            worst_sev = _worst_severity(agg["severities"])
            recent_items.append(
                {
                    "indicator_type": display_type(agg["type"]),
                    "indicator_value": agg["value"],
                    "occurrences": agg["occurrences"],
                    "risk_score": round(max_risk * 100, 1) if max_risk is not None else None,
                    "severity": worst_sev,
                    "sources": sorted(agg["sources"]),
                    "source_name": next(iter(sorted(agg["sources"])), None),
                    "last_seen": agg["last_seen"].isoformat() if agg["last_seen"] else None,
                }
            )

        return {
            "total_iocs": int(total_row["c"]),
            "total_findings": int(findings_row["c"]),
            "by_type": by_type,
            "recent": recent_items,
        }

    def suggest(self, query: str, *, limit: int = 8) -> dict[str, Any]:
        """Defang-aware autocomplete over distinct indicator values."""
        q = (query or "").strip().lower()
        if not q or len(q) < 2:
            return {"items": []}
        candidates = match_candidates(q)
        clauses = []
        params: list[Any] = []
        for c in candidates:
            clauses.append("f.indicator_value ILIKE %s ESCAPE '\\'")
            params.append(f"%{_escape_like(c)}%")
        where = "(" + " OR ".join(clauses) + ")" if clauses else "FALSE"
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            rows = conn.execute(
                f"""
                SELECT f.indicator_type, f.indicator_value,
                       count(*) AS occurrences,
                       max(f.risk_score) AS max_risk,
                       max(f.created_at) AS last_seen
                FROM findings f
                WHERE {where}
                GROUP BY f.indicator_type, f.indicator_value
                ORDER BY max(f.risk_score) DESC NULLS LAST, count(*) DESC, max(f.created_at) DESC
                LIMIT %s
                """,
                [*params, limit],
            ).fetchall()
        return {
            "items": [
                {
                    "indicator_type": display_type(r["indicator_type"]),
                    "indicator_value": r["indicator_value"],
                    "occurrences": int(r["occurrences"]),
                    "max_risk": _risk_to_percent(r["max_risk"]),
                    "last_seen": r["last_seen"].isoformat() if r["last_seen"] else None,
                }
                for r in rows
            ]
        }

    def detail(self, indicator_type: str, indicator_value: str) -> dict[str, Any]:
        """Aggregate all evidence for one IOC into an investigation view."""
        raw = indicator_value
        machine = machine_readable(raw, indicator_type)
        value_candidates = {raw, machine}
        # URL scheme variants and defang-marker removal.
        value_candidates.add(raw.replace("[", "").replace("]", ""))
        value_candidates.add(machine.lower())
        value_candidates.add(raw.lower())

        params: list[Any] = [indicator_type]
        placeholders = "(" + ", ".join(["%s"] * len(value_candidates)) + ")"
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            rows = conn.execute(
                f"""
                SELECT id, event_id, source_name, source_type, source_url,
                       record_id, indicator_type, indicator_value, defanged,
                       confidence, enrichment, risk_score, severity, created_at
                FROM findings
                WHERE indicator_type = %s
                  AND lower(indicator_value) IN {placeholders}
                ORDER BY created_at DESC, id DESC
                """,
                [*params, *[v.lower() for v in value_candidates]],
            ).fetchall()

        items = [_row(r) for r in rows]
        if not items:
            return {
                "indicator": {"type": indicator_type, "value": machine},
                "found": False,
                "findings": [],
                "first_seen": None,
                "last_seen": None,
                "sources": [],
                "distinct_sources": 0,
                "max_risk": None,
                "max_risk_severity": None,
                "best_confidence": None,
                "related_types": [],
            }

        first_seen = min((i["created_at"] for i in items if i.get("created_at")), default=None)
        last_seen = max((i["created_at"] for i in items if i.get("created_at")), default=None)
        sources = sorted({str(i["source_name"]) for i in items if i.get("source_name")})
        risk_scores: list[float] = [
            float(i["risk_score"]) for i in items if i.get("risk_score") is not None
        ]
        max_risk = max(risk_scores) if risk_scores else None
        severities = [str(i["severity"]) for i in items if i.get("severity")]
        max_sev = _worst_severity(severities)
        confidences: list[float] = [
            float(i["confidence"]) for i in items if i.get("confidence") is not None
        ]
        related_types = sorted({str(i["indicator_type"]) for i in items})

        return {
            "indicator": {"type": indicator_type, "value": machine},
            "found": True,
            "findings": items,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "sources": sources,
            "distinct_sources": len(sources),
            "max_risk": round(max_risk * 100, 1) if max_risk is not None else None,
            "max_risk_severity": max_sev,
            "best_confidence": round(max(confidences) * 100) if confidences else None,
            "related_types": related_types,
            "finding_count": len(items),
        }


_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "none": 0}


def _risk_to_percent(value: Any) -> int | None:
    if value is None:
        return None
    return round(float(value) * 100)


_DOMAIN_RE = re.compile(r"^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24}$")
_HASH_RE = re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
# File-like fragments that collectors occasionally mislabel as domains.
_NON_TLD = {
    "html", "htm", "php", "aspx", "asp", "js", "py", "cgi", "txt",
    "css", "json", "xml", "simp", "paste", "i2p", "stats", "relay",
}


def _example_valid(display: str, value: str) -> bool:
    """Whether a stored value is a plausible example for its analyst type.

    Only affects which *example* values are shown as clickable hints; the
    aggregate counts always reflect the full real dataset.
    """
    machine = defang_to_machine(value)
    try:
        if display == "ipv4":
            return ipaddress.ip_address(machine).version == 4
        if display == "ipv6":
            return ipaddress.ip_address(machine).version == 6
    except ValueError:
        return False
    if display == "hash":
        return bool(_HASH_RE.match(machine))
    if display == "email":
        return bool(_EMAIL_RE.match(machine))
    if display == "cve":
        return bool(_CVE_RE.match(machine))
    if display == "url":
        return machine.startswith(("http://", "https://")) and "." in machine
    if display == "onion":
        return machine.endswith(".onion") and len(machine.split(".")[0]) >= 16
    if display == "domain":
        if not _DOMAIN_RE.match(machine):
            return False
        tld = machine.rsplit(".", 1)[-1]
        return tld not in _NON_TLD
    return bool(machine)


def _worst_severity(severities: list[str]) -> str | None:
    if not severities:
        return None
    return max(severities, key=lambda s: _SEVERITY_ORDER.get(s, 0))


def _row(row: dict[str, Any]) -> dict[str, Any]:
    data = dict(row)
    if isinstance(data.get("created_at"), datetime):
        data["created_at"] = data["created_at"].isoformat()
    if isinstance(data.get("enrichment"), str):
        import json

        try:
            data["enrichment"] = json.loads(data["enrichment"])
        except json.JSONDecodeError:
            data["enrichment"] = {}
    return data


__all__ = ["IOCSearch"]
