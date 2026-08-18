"""Evidence-based AI insights (Level 5).

There is no LLM backend in the platform. These insights are computed from
real persisted data using deterministic rules: they summarize actual findings,
explain real risk scores with their correlation reasons, and recommend actions
derived from observed severity/categories. Every conclusion is labelled with
its confidence and source data so analysts know what is computed vs what would
require a model. This is an honest, non-fabricating analysis layer with a seam
for a future model.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from app.services.analytics import DashboardAnalytics
from app.services.findings import FindingsRepository
from app.services.iocs import IOCSearch

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "none": 0}

CATEGORY_KEYWORDS: dict[str, list[str]] = {
    "ransomware": ["ransomware", "lockbit", "conti", "cryptolocker", ".locked", "decryptor"],
    "phishing": ["phishing", "login page", "credential", "bank", "paypal"],
    "malware": ["malware", "trojan", "botnet", "qakbot", "emotet", "loader", "stealer"],
    "exploit": ["exploit", "cve-", "remote code", "rce", "zero-day"],
    "ddos": ["ddos", "denial of service", "amplification", "botnet attack"],
    "data-breach": ["breach", "leak", "dump", "compromised", "credentials dump"],
    "scam": ["scam", "fraud", "bcc", "sextortion"],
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
        since = (datetime.now(UTC) - timedelta(hours=hours)).isoformat()
        rows = self._findings.list(limit=500)

        # Threat summary over the window.
        in_window = [r for r in rows if str(r.get("created_at", "")) >= since]
        severity_counts: dict[str, int] = {}
        type_counts: dict[str, int] = {}
        categories: dict[str, int] = {}
        for row in in_window:
            sev = str(row.get("severity") or "low")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
            itype = str(row.get("indicator_type") or "unknown")
            type_counts[itype] = type_counts.get(itype, 0) + 1
            categories[_categorize(row)] = categories.get(_categorize(row), 0) + 1

        total = len(in_window)
        critical = severity_counts.get("critical", 0) + severity_counts.get("high", 0)

        summary_text = "No threat activity detected in the analysis window."
        if total:
            top_cat = max(categories.items(), key=lambda kv: kv[1])[0]
            summary_text = (
                f"{total} finding(s) in the last {hours}h across "
                f"{len(type_counts)} indicator type(s). "
                f"Most frequent category: {top_cat}. "
                f"{critical} critical/high severity."
            )

        # Risk analysis from the analytics summary (real aggregates).
        agg = self._analytics.summary()
        risk_analysis: dict[str, Any] = {
            "conclusion": "No significant risk observed."
            if not total
            else "Elevated threat activity detected.",
            "confidence": _conf_label(total, critical),
            "evidence": [
                f"{critical} critical/high severity finding(s)",
                f"{agg['active_iocs']} active IOCs",
                f"max risk score {agg['ai_risk_score_max']}/100"
                if agg["ai_risk_score_max"] is not None
                else "no risk-scored findings",
            ],
        }

        # IOC prioritization: top by risk score.
        top_iocs = self._analytics.top_iocs(limit=5)
        prioritization = {
            "conclusion": "No IOCs to prioritize."
            if not top_iocs
            else "Prioritize the following high-risk IOCs.",
            "items": top_iocs,
            "confidence": "high" if top_iocs else "none",
        }

        # Threat correlation: shared indicators/techniques among the sample.
        correlation = self._correlation(rows)

        # Anomaly detection: freshness + severity concentration.
        anomaly = self._anomaly(severity_counts, total)

        return {
            "generated_at": datetime.now(UTC).isoformat(),
            "window_hours": hours,
            "method": "deterministic evidence-based analysis (no LLM backend)",
            "threat_summary": {
                "conclusion": summary_text,
                "confidence": _conf_label(total, critical),
                "evidence": {
                    "total": total,
                    "severity_counts": severity_counts,
                    "type_counts": type_counts,
                    "categories": categories,
                },
            },
            "risk_analysis": risk_analysis,
            "ioc_prioritization": prioritization,
            "threat_correlation": correlation,
            "anomaly_detection": anomaly,
            "recommended_actions": _recommended_actions(severity_counts, categories, type_counts),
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
            "confidence": _conf_label(detail.get("finding_count", 0), detail.get("max_risk_severity") in ("critical", "high")),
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
        shared = [
            {"value": v, "sources": sorted(s), "source_count": len(s)}
            for v, s in by_value.items()
            if len(s) >= 2
        ]
        return {
            "conclusion": f"{len(shared)} indicator(s) reported by multiple sources."
            if shared
            else "No cross-source indicator correlation found in the sample.",
            "shared_indicators": shared[:10],
            "confidence": "high" if shared else "none",
        }

    def _anomaly(self, severity_counts: dict[str, int], total: int) -> dict[str, Any]:
        critical = severity_counts.get("critical", 0) + severity_counts.get("high", 0)
        anomalies: list[str] = []
        if total and critical / total >= 0.5:
            anomalies.append("majority of findings are critical/high severity")
        if total and len(severity_counts) == 1 and next(iter(severity_counts.values())) == total:
            anomalies.append(
                f"activity concentrated in a single severity bucket ({next(iter(severity_counts))})"
            )
        return {
            "conclusion": "No anomalies detected." if not anomalies else "Potential anomaly detected.",
            "anomalies": anomalies,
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
    return "other"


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


def _conf_label(total: int, critical: int) -> str:
    if not total:
        return "none"
    if critical:
        return "high"
    if total >= 5:
        return "medium"
    return "low"


def _recommended_actions(
    severity_counts: dict[str, int], categories: dict[str, int], type_counts: dict[str, int]
) -> list[dict[str, str]]:
    actions: list[dict[str, str]] = []
    if severity_counts.get("critical", 0):
        actions.append(
            {"priority": "critical", "action": "Investigate critical findings immediately and open a case."}
        )
    if severity_counts.get("high", 0):
        actions.append({"priority": "high", "action": "Review high-severity IOCs and correlate with existing cases."})
    if categories.get("ransomware"):
        actions.append({"priority": "medium", "action": "Check backups and segment affected systems (ransomware activity)."})
    if categories.get("phishing"):
        actions.append({"priority": "medium", "action": "Enforce MFA and review reported phishing indicators."})
    if categories.get("exploit") or type_counts.get("cve"):
        actions.append({"priority": "high", "action": "Prioritize patching for observed CVE indicators."})
    if not actions:
        actions.append({"priority": "low", "action": "No immediate action required; continue monitoring."})
    return actions


__all__ = ["AIInsights"]
