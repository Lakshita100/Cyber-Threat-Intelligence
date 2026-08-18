"""Report generation service (Level 5).

Reports are generated on demand from real persisted findings. Every
statistic in a report (totals, severity breakdown, categories, top IOCs,
sources, risk assessment) is computed from actual data; nothing is invented.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from app.services.ai import _categorize
from app.services.analytics import DashboardAnalytics
from app.services.findings import FindingsRepository
from app.services.iocs import IOCSearch
from app.services.level5 import Level5Store

REPORT_TYPES = {
    "daily": "Daily Threat Intelligence Report",
    "weekly": "Weekly Threat Intelligence Report",
    "incident": "Incident Report",
    "ioc": "IOC Investigation Report",
}


class ReportService:
    """Build report content from real findings and persist it."""

    def __init__(
        self,
        analytics: DashboardAnalytics,
        findings: FindingsRepository,
        iocs: IOCSearch,
        store: Level5Store,
    ) -> None:
        self._analytics = analytics
        self._findings = findings
        self._iocs = iocs
        self._store = store

    def generate(
        self,
        report_type: str,
        *,
        hours: int | None = None,
        ioc_type: str | None = None,
        ioc_value: str | None = None,
        title: str | None = None,
    ) -> dict[str, Any]:
        if report_type not in REPORT_TYPES:
            raise ValueError(f"unsupported report type {report_type!r}")

        rows = self._findings.list(limit=500)
        if hours:
            since = (datetime.now(UTC) - timedelta(hours=hours)).isoformat()
            rows = [r for r in rows if str(r.get("created_at", "")) >= since]

        period_end = datetime.now(UTC).isoformat()
        period_start = (datetime.now(UTC) - timedelta(hours=hours)).isoformat() if hours else None

        severity_counts: dict[str, int] = {}
        type_counts: dict[str, int] = {}
        categories: dict[str, int] = {}
        for row in rows:
            sev = str(row.get("severity") or "low")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
            itype = str(row.get("indicator_type") or "unknown")
            type_counts[itype] = type_counts.get(itype, 0) + 1
            categories[_categorize(row)] = categories.get(_categorize(row), 0) + 1

        top_iocs = self._analytics.top_iocs(limit=10)
        sources = sorted({str(r.get("source_name") or "") for r in rows if r.get("source_name")})

        risk = "No risk-scored findings in the reporting period."
        if rows:
            max_risk = max((r.get("risk_score") or 0.0) for r in rows)
            risk = f"Maximum observed risk score: {round(float(max_risk) * 100)}/100."

        actions = _report_actions(severity_counts, categories)

        resolved_title = title or REPORT_TYPES[report_type]
        content: dict[str, Any] = {
            "report_type": report_type,
            "title": resolved_title,
            "period": {"start": period_start, "end": period_end, "hours": hours},
            "scope": {
                "ioc_type": ioc_type,
                "ioc_value": ioc_value,
            } if ioc_type and ioc_value else None,
            "total_threats": len(rows),
            "severity_breakdown": severity_counts,
            "indicator_type_breakdown": type_counts,
            "category_breakdown": categories,
            "top_iocs": top_iocs,
            "sources": sources,
            "risk_assessment": risk,
            "recommended_actions": actions,
            "generated_at": datetime.now(UTC).isoformat(),
            "method": "generated from real persisted findings",
        }
        created = self._store.create_report(
            report_type,
            resolved_title,
            content,
            period_start=period_start,
            period_end=period_end,
        )
        return created

    def list(self) -> list[dict[str, Any]]:
        return self._store.list_reports()

    def get(self, report_id: int) -> dict[str, Any] | None:
        return self._store.get_report(report_id)

    def to_csv(self, report: dict[str, Any]) -> str:
        content = report.get("content") or {}
        lines: list[list[str]] = []
        lines.append(["Report", str(report.get("title") or "")])
        lines.append(["Type", str(report.get("report_type") or "")])
        lines.append(["Period start", str(report.get("period_start") or "")])
        lines.append(["Period end", str(report.get("period_end") or "")])
        lines.append(["Generated", str(report.get("created_at") or "")])
        lines.append([])
        lines.append(["Total threats", str(content.get("total_threats") or 0)])
        for sev, count in (content.get("severity_breakdown") or {}).items():
            lines.append([f"Severity {sev}", str(count)])
        lines.append([])
        lines.append(["Top IOCs"])
        for ioc in content.get("top_iocs") or []:
            lines.append(
                [
                    str(ioc.get("indicator_type") or ""),
                    str(ioc.get("indicator_value") or ""),
                    str(ioc.get("max_risk") or ""),
                    str(ioc.get("severity") or ""),
                ]
            )
        lines.append([])
        lines.append(["Sources"])
        for source in content.get("sources") or []:
            lines.append([source])
        lines.append([])
        lines.append(["Risk assessment", str(content.get("risk_assessment") or "")])
        lines.append(["Recommended actions"])
        for action in content.get("recommended_actions") or []:
            lines.append([str(action.get("priority") or ""), str(action.get("action") or "")])
        import csv
        import io

        buf = io.StringIO()
        writer = csv.writer(buf)
        for line in lines:
            writer.writerow(line)
        return buf.getvalue()


def _report_actions(severity_counts: dict[str, int], categories: dict[str, int]) -> list[dict[str, str]]:
    actions: list[dict[str, str]] = []
    if severity_counts.get("critical", 0):
        actions.append({"priority": "critical", "action": "Investigate critical findings immediately."})
    if severity_counts.get("high", 0):
        actions.append({"priority": "high", "action": "Review high-severity IOCs and correlate with cases."})
    if categories.get("ransomware"):
        actions.append({"priority": "medium", "action": "Verify backups and isolate affected systems (ransomware)."})
    if categories.get("phishing"):
        actions.append({"priority": "medium", "action": "Enforce MFA and review phishing indicators."})
    if categories.get("exploit"):
        actions.append({"priority": "high", "action": "Prioritize patching for exploited CVEs."})
    if not actions:
        actions.append({"priority": "low", "action": "No immediate action required; continue monitoring."})
    return actions


__all__ = ["ReportService"]
