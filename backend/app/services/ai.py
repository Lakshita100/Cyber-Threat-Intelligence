"""Evidence-based AI insights (Level 5).

There is no LLM backend in the platform. These insights are computed from
real persisted data using deterministic rules: they summarize actual findings,
explain real risk scores with their correlation reasons, and recommend actions
derived from observed severity/categories. Every conclusion is labelled with
its confidence and source data so analysts know what is computed vs what would
require a model. This is an honest, non-fabricating analysis layer with a seam
for a future model.

The analysis window is queried in full (no capped sample), so every metric
reflects the entire persisted dataset within the requested window.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, TypedDict

import psycopg

from app.services.analytics import DashboardAnalytics
from app.services.findings import FindingsRepository
from app.services.iocs import IOCSearch

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "none": 0}
_CRITICAL_SEVERITIES = ("critical", "high")


class SharedIndicator(TypedDict):
    value: str
    sources: list[str]
    source_count: int

CATEGORY_KEYWORDS: dict[str, list[str]] = {
    "ransomware": ["ransomware", "lockbit", "conti", "cryptolocker", ".locked", "decryptor"],
    "phishing": ["phishing", "login page", "credential", "bank", "paypal"],
    "malware": ["malware", "trojan", "botnet", "qakbot", "emotet", "loader", "stealer"],
    "exploit": ["exploit", "cve-", "remote code", "rce", "zero-day"],
    "ddos": ["ddos", "denial of service", "amplification", "botnet attack"],
    "data-breach": ["breach", "leak", "dump", "compromised", "credentials dump"],
    "scam": ["scam", "fraud", "bcc", "sextortion"],
}

# Deterministic fallback categories derived from the stored indicator type.
_TYPE_FALLBACK_CATEGORY = {
    "cve": "vulnerability",
    "sha256": "malware-artifact",
    "sha1": "malware-artifact",
    "md5": "malware-artifact",
    "ipv4": "infrastructure",
    "ipv6": "infrastructure",
    "email": "email-address",
    "onion": "darknet-address",
}


class AIInsights:
    """Deterministic, evidence-based CTI analysis over real platform data."""

    def __init__(
        self,
        analytics: DashboardAnalytics,
        findings_repo: FindingsRepository,
        ioc_search: IOCSearch,
    ) -> None:
        self._analytics = analytics
        self._findings = findings_repo
        self._iocs = ioc_search

    def insights(self, hours: int = 24) -> dict[str, Any]:
        rows = self._analytics.window_rows(hours)

        total = len(rows)
        severity_counts: dict[str, int] = {}
        type_counts: dict[str, int] = {}
        category_counts: dict[str, int] = {}
        source_counts: dict[str, int] = {}
        unique_iocs: set[tuple[str, str]] = set()
        max_risk: float | None = None
        min_risk: float | None = None
        risk_sum = 0.0
        risk_count = 0
        last_updated: str | None = None
        earliest_seen: str | None = None

        for row in rows:
            sev = str(row.get("severity") or "low")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
            itype = str(row.get("indicator_type") or "unknown")
            type_counts[itype] = type_counts.get(itype, 0) + 1
            cat = _categorize(row)
            category_counts[cat] = category_counts.get(cat, 0) + 1
            src = str(row.get("source_name") or "unknown")
            source_counts[src] = source_counts.get(src, 0) + 1
            value = str(row.get("indicator_value") or "")
            if value:
                unique_iocs.add((itype, value))
            rs = row.get("risk_score")
            if rs is not None and isinstance(rs, (int, float)):
                if max_risk is None or rs > max_risk:
                    max_risk = rs
                if min_risk is None or rs < min_risk:
                    min_risk = rs
                risk_sum += rs
                risk_count += 1
            created = str(row.get("created_at") or "")
            if created:
                if earliest_seen is None or created < earliest_seen:
                    earliest_seen = created
                if last_updated is None or created > last_updated:
                    last_updated = created

        critical = severity_counts.get("critical", 0) + severity_counts.get("high", 0)
        avg_risk = (risk_sum / risk_count) if risk_count else None
        max_risk_pct = _risk_to_percent(max_risk)
        unique_sources = len(source_counts)
        unique_ioc_count = len(unique_iocs)

        summary_text = "No threat activity detected in the analysis window."
        if total:
            top_cat = max(category_counts.items(), key=lambda kv: kv[1])[0]
            top_type = max(type_counts.items(), key=lambda kv: kv[1])[0]
            summary_text = (
                f"{total} finding(s) in the last {hours}h across "
                f"{len(type_counts)} indicator type(s) from {unique_sources} source(s). "
                f"Most frequent category: {top_cat}; most frequent type: {top_type}. "
                f"{critical} critical/high severity."
            )

        evidence = {
            "total": total,
            "severity_counts": severity_counts,
            "type_counts": type_counts,
            "category_counts": category_counts,
            "source_counts": source_counts,
            "unique_iocs": unique_ioc_count,
            "unique_sources": unique_sources,
            "critical_count": severity_counts.get("critical", 0),
            "high_count": severity_counts.get("high", 0),
            "last_updated": last_updated,
            "earliest_seen": earliest_seen,
            "avg_risk": avg_risk,
            "max_risk": max_risk_pct,
        }

        # Risk analysis over the full window dataset.
        risk_analysis = {
            "conclusion": "No significant risk observed."
            if not total
            else "Elevated threat activity detected.",
            "confidence": _conf_label(total, critical),
            "categories": _dimension_risk(rows, lambda r: _categorize(r)),
            "types": _dimension_risk(rows, lambda r: str(r.get("indicator_type") or "unknown")),
            "sources": _dimension_risk(rows, lambda r: str(r.get("source_name") or "unknown")),
        }

        # IOC prioritization within the same analysis window.
        top_iocs = self._analytics.top_iocs(limit=5, hours=hours)
        prioritization = {
            "conclusion": "No IOCs to prioritize."
            if not top_iocs.get("items")
            else "Prioritize the following high-risk IOCs.",
            "items": top_iocs.get("items", []),
            "total": top_iocs.get("total", 0),
            "window": top_iocs.get("window", f"{hours}h"),
            "confidence": "high" if top_iocs.get("items") else "none",
        }

        # Threat correlation: shared indicators among the window sample.
        correlation = self._correlation(rows)

        # Anomaly detection: current window vs. previous window baseline.
        anomaly = self._anomaly(hours, severity_counts, total)

        # Evidence-based alternatives for actor / campaign panels.
        actor_evidence = _infrastructure_clusters(rows)
        campaign_evidence = _event_clusters(rows)

        return {
            "generated_at": datetime.now(UTC).isoformat(),
            "window_hours": hours,
            "method": "deterministic evidence-based analysis (no LLM backend)",
            "threat_summary": {
                "conclusion": summary_text,
                "confidence": _conf_label(total, critical),
                "evidence": evidence,
            },
            "risk_analysis": risk_analysis,
            "ioc_prioritization": prioritization,
            "threat_correlation": correlation,
            "anomaly_detection": anomaly,
            "threat_actors": {
                "available": False,
                "note": (
                    "No evidence-backed actor attribution is available. The platform "
                    "graph does not yet model threat actors; no attribution is fabricated."
                ),
                "infrastructure_clusters": actor_evidence,
            },
            "campaigns": {
                "available": False,
                "note": (
                    "No campaign correlation is implemented. The platform graph does not "
                    "yet model campaigns; clusters below are derived from real collection "
                    "events (shared event_id) and shared-source indicators."
                ),
                "clusters": campaign_evidence,
            },
            "recommended_actions": _recommended_actions(
                severity_counts,
                category_counts,
                type_counts,
                correlation.get("shared_indicators", []),
            ),
            "confidence": _evidence_confidence(total, critical, unique_sources, max_risk_pct),
        }

    def ioc_explanation(self, indicator_type: str, indicator_value: str) -> dict[str, Any]:
        detail = self._iocs.detail(indicator_type, indicator_value)
        if not detail.get("found"):
            return {
                "conclusion": f"No evidence found for {indicator_type}:{indicator_value}.",
                "confidence": "none",
                "evidence": [],
            }
        reasons: list[str] = []
        if detail.get("max_risk") is not None:
            reasons.append(f"max risk score {detail['max_risk']}/100")
        if detail.get("distinct_sources", 0) >= 2:
            reasons.append(f"observed by {detail['distinct_sources']} independent sources")
        elif detail.get("distinct_sources"):
            reasons.append(f"observed by {detail['distinct_sources']} source(s)")
        if detail.get("finding_count", 0) >= 2:
            reasons.append(f"{detail['finding_count']} recorded observations")
        if not reasons:
            reasons.append("recorded in platform findings")
        return {
            "conclusion": f"{indicator_type}:{detail['indicator']['value']} is a tracked IOC.",
            "confidence": _conf_label(
                detail.get("finding_count", 0),
                detail.get("max_risk_severity") in ("critical", "high"),
            ),
            "evidence": reasons,
            "indicator": detail.get("indicator"),
        }

    def _correlation(self, rows: list[dict[str, Any]]) -> dict[str, Any]:
        by_value: dict[str, set[str]] = {}
        by_type: dict[str, set[str]] = {}
        for row in rows:
            value = str(row.get("indicator_value") or "")
            by_value.setdefault(value, set()).add(str(row.get("source_name") or ""))
            by_type.setdefault(str(row.get("indicator_type") or ""), set()).add(value)
        shared: list[SharedIndicator] = [
            {"value": v, "sources": sorted(s), "source_count": len(s)}
            for v, s in by_value.items()
            if len(s) >= 2
        ]
        shared.sort(key=lambda x: x["source_count"], reverse=True)
        return {
            "conclusion": f"{len(shared)} indicator(s) reported by multiple sources."
            if shared
            else "No cross-source indicator correlation found in the sample.",
            "shared_indicators": shared[:10],
            "confidence": "high" if shared else "none",
        }

    def _anomaly(
        self,
        hours: int,
        severity_counts: dict[str, int],
        total: int,
    ) -> dict[str, Any]:
        critical = severity_counts.get("critical", 0) + severity_counts.get("high", 0)
        anomalies: list[dict[str, Any]] = []

        current_crit_high = critical
        previous_total: int | None = None
        previous_crit_high: int | None = None
        try:
            buckets = self._analytics.trends(hours=hours * 2)
            cutoff = (datetime.now(UTC) - timedelta(hours=hours)).isoformat()
            prev_total = 0
            prev_crit = 0
            for bucket in buckets:
                t = str(bucket.get("time") or "")
                if t and t >= cutoff:
                    continue
                prev_total += int(bucket.get("count") or 0)
                prev_crit += int(bucket.get("critical") or 0) + int(bucket.get("high") or 0)
            if prev_total > 0:
                previous_total = prev_total
                previous_crit_high = prev_crit
        except (psycopg.Error, OSError):
            previous_total = None
            previous_crit_high = None

        change_pct = None
        if previous_total and total > 0:
            change_pct = round(((total - previous_total) / previous_total) * 100)

        if change_pct is not None and change_pct >= 40:
            anomalies.append(
                {
                    "title": "Activity Spike",
                    "detail": (
                        f"Findings increased {change_pct}% compared with the previous "
                        f"{hours}-hour window."
                    ),
                    "magnitude": change_pct,
                    "severity": "high",
                    "confidence": "medium",
                }
            )
        if (
            previous_crit_high
            and current_crit_high > previous_crit_high
            and (current_crit_high - previous_crit_high) >= 3
        ):
            anomalies.append(
                {
                    "title": "Severity Spike",
                    "detail": (
                        f"Critical/high findings increased from {previous_crit_high} → "
                        f"{current_crit_high}."
                    ),
                    "magnitude": current_crit_high - previous_crit_high,
                    "severity": "critical",
                    "confidence": "medium",
                }
            )
        if total and critical / total >= 0.5:
            anomalies.append(
                {
                    "title": "Severity Concentration",
                    "detail": "The majority of findings are critical/high severity.",
                    "magnitude": round(critical / total * 100),
                    "severity": "high",
                    "confidence": "medium",
                }
            )
        if total and len(severity_counts) == 1 and next(iter(severity_counts.values())) == total:
            anomalies.append(
                {
                    "title": "Single Severity Concentration",
                    "detail": (
                        f"All activity is concentrated in a single severity bucket "
                        f"({next(iter(severity_counts))})."
                    ),
                    "magnitude": 100,
                    "severity": "medium",
                    "confidence": "low",
                }
            )

        return {
            "conclusion": "No significant anomalies detected." if not anomalies else "Potential anomaly detected.",
            "anomalies": anomalies,
            "baseline": {
                "current_total": total,
                "previous_total": previous_total,
                "change_percent": change_pct,
                "current_critical_high": current_crit_high,
                "previous_critical_high": previous_crit_high,
                "current_window_hours": hours,
                "baseline_window_hours": hours,
            },
            "analyzed_findings": total,
            "confidence": "medium" if anomalies else "low",
        }


def _categorize(row: dict[str, Any]) -> str:
    haystack = " ".join(
        [
            str(row.get("indicator_value") or ""),
            str(row.get("record_id") or ""),
            _enrich_text(row.get("enrichment")),
        ]
    ).lower()
    for category, keywords in CATEGORY_KEYWORDS.items():
        if any(k in haystack for k in keywords):
            return category
    return _TYPE_FALLBACK_CATEGORY.get(str(row.get("indicator_type") or ""), "other")


def _enrich_text(enrichment: Any) -> str:
    if isinstance(enrichment, dict):
        parts = [
            str(enrichment.get("cve_id") or ""),
            str(enrichment.get("description") or ""),
            str(enrichment.get("title") or ""),
        ]
        return " ".join(parts)
    if isinstance(enrichment, str):
        return enrichment
    return ""


def _risk_to_percent(value: Any) -> int | None:
    if value is None:
        return None
    return round(float(value) * 100)


def _dimension_risk(rows: list[dict[str, Any]], key_fn: Any) -> list[dict[str, Any]]:
    """Aggregate risk metrics per dimension (category / type / source)."""
    groups: dict[str, dict[str, Any]] = {}
    for row in rows:
        key = key_fn(row)
        group = groups.setdefault(
            key,
            {"count": 0, "risks": [], "critical_high": 0},
        )
        group["count"] += 1
        rs = row.get("risk_score")
        if isinstance(rs, (int, float)):
            group["risks"].append(rs)
        if str(row.get("severity")) in _CRITICAL_SEVERITIES:
            group["critical_high"] += 1

    total = len(rows) or 1
    out: list[dict[str, Any]] = []
    for key, group in groups.items():
        risks = group["risks"]
        avg = sum(risks) / len(risks) if risks else None
        mx = max(risks) if risks else None
        out.append(
            {
                "key": key,
                "count": group["count"],
                "avg_risk": _risk_to_percent(avg),
                "max_risk": _risk_to_percent(mx),
                "critical_high_count": group["critical_high"],
                "percentage": round(group["count"] / total * 100, 1),
            }
        )
    # Priority: highest risk first, then frequency.
    out.sort(key=lambda x: (x["max_risk"] or 0, x["count"]), reverse=True)
    return out


def _infrastructure_clusters(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Indicators reported by 2+ independent sources (real evidence)."""
    by_value: dict[str, dict[str, Any]] = {}
    for row in rows:
        value = str(row.get("indicator_value") or "")
        if not value:
            continue
        entry = by_value.setdefault(value, {"sources": set(), "count": 0, "max_risk": None, "severity": None})
        entry["sources"].add(str(row.get("source_name") or ""))
        entry["count"] += 1
        rs = row.get("risk_score")
        if isinstance(rs, (int, float)) and (entry["max_risk"] is None or rs > entry["max_risk"]):
            entry["max_risk"] = rs
            entry["severity"] = str(row.get("severity") or "")
    clusters = [
        {
            "indicator_value": value,
            "indicator_type": _cluster_type(rows, value),
            "indicator_count": entry["count"],
            "sources": sorted(entry["sources"]),
            "source_count": len(entry["sources"]),
            "max_risk": _risk_to_percent(entry["max_risk"]),
            "severity": entry["severity"],
        }
        for value, entry in by_value.items()
        if len(entry["sources"]) >= 2
    ]
    clusters.sort(key=lambda x: (x["source_count"], x["max_risk"] or 0), reverse=True)
    return clusters[:8]


def _cluster_type(rows: list[dict[str, Any]], value: str) -> str | None:
    for row in rows:
        if str(row.get("indicator_value") or "") == value:
            return str(row.get("indicator_type") or None)
    return None


def _event_clusters(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group findings by real collection event (shared event_id)."""
    by_event: dict[str, dict[str, Any]] = {}
    for row in rows:
        event = str(row.get("event_id") or "")
        if not event:
            continue
        entry = by_event.setdefault(
            event,
            {"iocs": set(), "sources": set(), "max_risk": None, "severity": None, "first_seen": None, "last_seen": None},
        )
        value = str(row.get("indicator_value") or "")
        if value:
            entry["iocs"].add(value)
        entry["sources"].add(str(row.get("source_name") or ""))
        rs = row.get("risk_score")
        if isinstance(rs, (int, float)) and (entry["max_risk"] is None or rs > entry["max_risk"]):
            entry["max_risk"] = rs
            entry["severity"] = str(row.get("severity") or "")
        created = str(row.get("created_at") or "")
        if created:
            if entry["first_seen"] is None or created < entry["first_seen"]:
                entry["first_seen"] = created
            if entry["last_seen"] is None or created > entry["last_seen"]:
                entry["last_seen"] = created
    clusters = [
        {
            "event_id": event,
            "indicator_count": len(entry["iocs"]),
            "sources": sorted(entry["sources"]),
            "source_count": len(entry["sources"]),
            "max_risk": _risk_to_percent(entry["max_risk"]),
            "severity": entry["severity"],
            "first_seen": entry["first_seen"],
            "last_seen": entry["last_seen"],
        }
        for event, entry in by_event.items()
        if len(entry["iocs"]) >= 2
    ]
    clusters.sort(key=lambda x: (x["max_risk"] or 0, x["indicator_count"]), reverse=True)
    return clusters[:6]


def _conf_label(total: int, critical: int) -> str:
    if not total:
        return "none"
    if critical:
        return "high"
    if total >= 5:
        return "medium"
    return "low"


def _evidence_confidence(
    total: int,
    critical: int,
    unique_sources: int,
    max_risk_pct: int | None,
) -> dict[str, Any]:
    if not total:
        confidence_level = "none"
    elif unique_sources >= 3 or (total >= 50 and unique_sources >= 2):
        confidence_level = "high"
    elif total >= 10:
        confidence_level = "medium"
    else:
        confidence_level = "low"

    risk_level = _risk_level(max_risk_pct)

    reasons: list[str] = []
    if total:
        reasons.append(f"{total} finding(s) analyzed in the window")
    if unique_sources:
        reasons.append(f"reported by {unique_sources} independent source(s)")
    if critical:
        reasons.append(f"{critical} critical/high severity observation(s)")
    if max_risk_pct is not None:
        reasons.append(f"max risk score {max_risk_pct}/100")

    return {
        "risk_score": max_risk_pct,
        "risk_level": risk_level,
        "confidence_level": confidence_level,
        "reasons": reasons,
    }


def _risk_level(score_pct: int | None) -> str:
    if score_pct is None:
        return "none"
    if score_pct >= 80:
        return "critical"
    if score_pct >= 60:
        return "high"
    if score_pct >= 35:
        return "medium"
    return "low"


def _recommended_actions(
    severity_counts: dict[str, int],
    categories: dict[str, int],
    type_counts: dict[str, int],
    shared_indicators: list[dict[str, Any]],
) -> list[dict[str, str]]:
    actions: list[dict[str, str]] = []
    critical = severity_counts.get("critical", 0)
    high = severity_counts.get("high", 0)
    if critical:
        actions.append(
            {
                "priority": "critical",
                "reason": f"{critical} critical finding(s) observed in the analysis window",
                "action": "Investigate critical findings immediately and open a case.",
            }
        )
    if high:
        actions.append(
            {
                "priority": "high",
                "reason": f"{high} high-severity finding(s) observed in the analysis window",
                "action": "Review high-severity IOCs and correlate with existing cases.",
            }
        )
    if categories.get("ransomware"):
        actions.append(
            {
                "priority": "medium",
                "reason": "Ransomware-related indicators observed",
                "action": "Check backups and segment affected systems (ransomware activity).",
            }
        )
    if categories.get("phishing") or type_counts.get("email"):
        actions.append(
            {
                "priority": "medium",
                "reason": "Phishing / email-related indicators observed",
                "action": "Enforce MFA and review reported phishing indicators.",
            }
        )
    if type_counts.get("cve") or categories.get("exploit") or categories.get("vulnerability"):
        actions.append(
            {
                "priority": "high",
                "reason": "CVE / vulnerability indicators present in active findings",
                "action": "Prioritize patching for observed CVE indicators.",
            }
        )
    if shared_indicators:
        actions.append(
            {
                "priority": "high",
                "reason": f"{len(shared_indicators)} indicator(s) reported by multiple independent sources",
                "action": "Investigate infrastructure appearing across multiple independent sources.",
            }
        )
    if type_counts.get("ipv4") or type_counts.get("ipv6"):
        actions.append(
            {
                "priority": "medium",
                "reason": "IP-based indicators present in the window",
                "action": "Check internal logs for communication with the observed IPs.",
            }
        )
    if not actions:
        actions.append(
            {
                "priority": "low",
                "reason": "No immediate indicators require action in the analysis window",
                "action": "Continue monitoring.",
            }
        )
    return actions


__all__ = ["AIInsights"]