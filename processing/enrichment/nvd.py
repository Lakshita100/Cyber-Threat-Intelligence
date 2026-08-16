"""NVD (NIST National Vulnerability Database) CVE enrichment.

Provides real CVE metadata lookups via the NVD API 2.0. Responses are cached
in memory for the configured TTL to respect NVD rate limits. Lookup failures
degrade gracefully: the enrichment carries an error marker instead of
breaking the pipeline.
"""

from __future__ import annotations

import time
from typing import Any

import requests
import structlog
from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = structlog.get_logger(__name__)


class NvdSettings(BaseSettings):
    """Configuration for NVD CVE enrichment lookups."""

    model_config = SettingsConfigDict(
        env_file=".env", env_prefix="NVD_", extra="ignore"
    )

    api_url: str = Field(
        default="https://services.nvd.nist.gov/rest/json/cves/2.0",
        validation_alias=AliasChoices("NVD_API_URL", "NVD_URL"),
    )
    api_key: str | None = Field(
        default=None,
        validation_alias=AliasChoices("NVD_API_KEY", "NVD_KEY"),
    )
    timeout_seconds: float = 15.0
    max_retries: int = 2
    retry_backoff_seconds: float = 2.0
    cache_ttl_seconds: float = 86400.0


class NvdClient:
    """Queries the NVD API 2.0 and caches responses."""

    def __init__(self, settings: NvdSettings | None = None) -> None:
        self._settings = settings or NvdSettings()
        self._cache: dict[str, tuple[float, dict[str, Any]]] = {}

    def lookup(self, cve_id: str) -> dict[str, Any]:
        """Return enriched metadata for a CVE id.

        Returns a dict with keys: ``cve_id``, ``cvss``, ``severity``,
        ``description``, ``published``, ``references`` and ``lookup``
        (one of ``ok``, ``not_found``, ``error``). Never raises.
        """
        normalized = cve_id.upper().strip()
        cached = self._cache.get(normalized)
        if cached and time.monotonic() - cached[0] < self._settings.cache_ttl_seconds:
            return cached[1]

        result = self._fetch(normalized)
        self._cache[normalized] = (time.monotonic(), result)
        return result

    def _fetch(self, cve_id: str) -> dict[str, Any]:
        params: dict[str, str] = {"cveId": cve_id}
        headers = {"Accept": "application/json"}
        if self._settings.api_key:
            headers["apiKey"] = self._settings.api_key

        last_error: Exception | None = None
        for attempt in range(1, self._settings.max_retries + 1):
            try:
                response = requests.get(
                    self._settings.api_url,
                    params=params,
                    headers=headers,
                    timeout=self._settings.timeout_seconds,
                )
            except requests.RequestException as exc:
                last_error = exc
                if attempt < self._settings.max_retries:
                    time.sleep(self._settings.retry_backoff_seconds * attempt)
                    continue
                break

            if response.status_code == 404:
                return {"cve_id": cve_id, "lookup": "not_found", "cvss": None}
            if response.status_code == 200:
                return self._parse(response.json())
            last_error = requests.HTTPError(
                f"NVD returned {response.status_code} for {cve_id}"
            )
            if response.status_code in (429, 500, 502, 503) and attempt < self._settings.max_retries:
                time.sleep(self._settings.retry_backoff_seconds * attempt)
                continue
            break

        logger.warning("nvd_lookup_failed", cve_id=cve_id, error=str(last_error))
        return {"cve_id": cve_id, "lookup": "error", "cvss": None}

    @staticmethod
    def _parse(payload: dict[str, Any]) -> dict[str, Any]:
        vulns = payload.get("vulnerabilities") or []
        if not vulns:
            return {}
        cve = vulns[0].get("cve", {})

        base_score: float | None = None
        severity: str | None = None
        metrics = cve.get("metrics", {})
        for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            for metric in metrics.get(metric_key) or []:
                data = metric.get("cvssData", {})
                if data.get("baseScore") is not None:
                    base_score = float(data["baseScore"])
                    severity = data.get("baseSeverity") or metric.get(
                        "baseSeverity"
                    )
                    break
            if base_score is not None:
                break

        descriptions = cve.get("descriptions") or []
        description = next(
            (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
            "",
        )

        references = [
            r.get("url", "")
            for r in (cve.get("references") or [])
            if r.get("url")
        ]

        return {
            "cve_id": cve.get("id", ""),
            "cvss": base_score,
            "severity": severity,
            "description": description,
            "published": cve.get("published"),
            "references": references[:10],
            "lookup": "ok",
        }


__all__ = ["NvdClient", "NvdSettings"]