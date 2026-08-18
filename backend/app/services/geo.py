"""Threat geolocation service (Level 5).

The platform has no GeoIP provider/data source. This service is an explicit,
honest seam: IPs are never assigned a fabricated country. The dashboard and
Threat Map display "Unknown / Unresolved" until a geolocation source is wired
in. A future provider only needs to implement :meth:`resolve`.
"""

from __future__ import annotations

from typing import Any

import psycopg
from psycopg.rows import dict_row


class GeoService:
    """Aggregate geographic distribution of threat IPs (honest, unresolved)."""

    def __init__(self, dsn: str) -> None:
        self._dsn = dsn

    def resolve(self, ip: str) -> dict[str, Any] | None:
        """Resolve an IP to a country. Returns None until a provider is wired."""
        return None

    def distribution(self) -> dict[str, Any]:
        """Aggregate IP indicators by country.

        With no GeoIP provider every IP is unresolved; counts of resolvable
        vs total are reported so the UI can be honest about coverage.
        """
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            total_row = conn.execute(
                "SELECT count(*) AS c FROM findings WHERE indicator_type IN ('ipv4', 'ipv6')"
            ).fetchone()
            assert total_row is not None
        total = int(total_row["c"])
        return {
            "provider": None,
            "note": "No geolocation provider configured; all IPs are unresolved.",
            "total_ips": total,
            "resolved": 0,
            "unresolved": total,
            "countries": [],
        }
