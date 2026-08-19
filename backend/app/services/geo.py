"""Cached GeoIP aggregation for globally routable threat indicators."""

from __future__ import annotations

import ipaddress
from collections import Counter
from typing import Any

import psycopg
import requests
from psycopg.rows import dict_row


class GeoService:
    """Resolve public IP indicators through an explicit, cacheable provider."""

    def __init__(self, dsn: str, *, enabled: bool = True, base_url: str = "https://ipwho.is") -> None:
        self._dsn = dsn
        self._enabled = enabled
        self._base_url = base_url.rstrip("/")

    def _init_schema(self, conn: psycopg.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS geo_cache (
                ip TEXT PRIMARY KEY, country TEXT, country_code TEXT,
                resolved BOOLEAN NOT NULL, provider TEXT NOT NULL
            )
            """
        )

    def resolve(self, ip: str, conn: psycopg.Connection) -> dict[str, str] | None:
        normalized_ip = ip.replace("[.]", ".")
        try:
            if not ipaddress.ip_address(normalized_ip).is_global:
                return None
        except ValueError:
            return None
        cached = conn.execute("SELECT country, country_code, resolved FROM geo_cache WHERE ip = %s", (normalized_ip,)).fetchone()
        if cached:
            return {"country": str(cached["country"]), "country_code": str(cached["country_code"])} if cached["resolved"] else None
        if not self._enabled:
            return None
        try:
            response = requests.get(f"{self._base_url}/{normalized_ip}", timeout=3, headers={"Accept": "application/json"})
            payload = response.json() if response.ok else {}
            country = payload.get("country") if payload.get("success") else None
            country_code = payload.get("country_code") if payload.get("success") else None
        except (requests.RequestException, ValueError):
            country = country_code = None
        conn.execute(
            "INSERT INTO geo_cache (ip, country, country_code, resolved, provider) VALUES (%s, %s, %s, %s, %s) ON CONFLICT (ip) DO NOTHING",
            (normalized_ip, country, country_code, bool(country), "ipwho.is"),
        )
        return {"country": str(country), "country_code": str(country_code)} if country else None

    def distribution(self) -> dict[str, Any]:
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            self._init_schema(conn)
            rows = conn.execute(
                "SELECT indicator_value AS ip, count(*) AS count FROM findings WHERE indicator_type IN ('ipv4', 'ipv6') GROUP BY indicator_value"
            ).fetchall()
            total = sum(int(row["count"]) for row in rows)
            countries: Counter[str] = Counter()
            resolved = 0
            for row in rows:
                location = self.resolve(str(row["ip"]), conn)
                if location:
                    countries[location["country"]] += int(row["count"])
                    resolved += int(row["count"])
            conn.commit()
        return {
            "provider": "ipwho.is" if self._enabled else None,
            "note": "Public IP indicators are resolved through ipwho.is and cached locally." if self._enabled else "GeoIP is disabled; set GEOIP_ENABLED=true to resolve public IP indicators.",
            "total_ips": total,
            "resolved": resolved,
            "unresolved": total - resolved,
            "countries": [{"country": country, "count": count} for country, count in countries.most_common()],
        }
