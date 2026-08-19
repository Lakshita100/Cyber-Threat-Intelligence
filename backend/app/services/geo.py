"""Cached GeoIP aggregation for globally routable threat indicators."""

from __future__ import annotations

import ipaddress
from collections import Counter
from datetime import datetime
from typing import Any

import psycopg
import requests
from psycopg.rows import dict_row

IP_TYPES = ("ipv4", "ipv6")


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
                city TEXT, region TEXT, latitude DOUBLE PRECISION, longitude DOUBLE PRECISION,
                resolved BOOLEAN NOT NULL, provider TEXT NOT NULL
            )
            """
        )
        # Migrate older tables created before city/region/coordinates were stored.
        for _, ddl in (
            ("city", "ADD COLUMN IF NOT EXISTS city TEXT"),
            ("region", "ADD COLUMN IF NOT EXISTS region TEXT"),
            ("latitude", "ADD COLUMN IF NOT EXISTS latitude DOUBLE PRECISION"),
            ("longitude", "ADD COLUMN IF NOT EXISTS longitude DOUBLE PRECISION"),
        ):
            conn.execute(f"ALTER TABLE geo_cache {ddl}")

    def _location_from_row(self, row: dict[str, Any]) -> dict[str, Any] | None:
        if not row or not row.get("resolved") or not row.get("latitude") or not row.get("longitude"):
            return None
        return {
            "country": str(row["country"]),
            "country_code": str(row["country_code"]),
            "city": str(row["city"]) if row.get("city") else None,
            "region": str(row["region"]) if row.get("region") else None,
            "latitude": float(row["latitude"]),
            "longitude": float(row["longitude"]),
        }

    def resolve(self, ip: str, conn: psycopg.Connection) -> dict[str, Any] | None:
        normalized_ip = ip.replace("[.]", ".")
        try:
            if not ipaddress.ip_address(normalized_ip).is_global:
                return None
        except ValueError:
            return None
        cached = conn.execute(
            "SELECT country, country_code, city, region, latitude, longitude, resolved FROM geo_cache WHERE ip = %s",
            (normalized_ip,),
        ).fetchone()
        if cached and cached["resolved"] and cached["latitude"] is not None and cached["longitude"] is not None:
            return self._location_from_row(cached)
        if not self._enabled:
            return None
        # Either the IP is uncached, or a legacy cache row was resolved before
        # coordinates were stored; re-fetch to enrich it with lat/lon.
        try:
            response = requests.get(f"{self._base_url}/{normalized_ip}", timeout=3, headers={"Accept": "application/json"})
            payload = response.json() if response.ok else {}
            success = bool(payload.get("success"))
            country = payload.get("country") if success else None
            country_code = payload.get("country_code") if success else None
            city = payload.get("city") if success else None
            region = payload.get("region") if success else None
            latitude = payload.get("latitude") if success else None
            longitude = payload.get("longitude") if success else None
        except (requests.RequestException, ValueError):
            country = country_code = city = region = latitude = longitude = None
        conn.execute(
            """
            INSERT INTO geo_cache (ip, country, country_code, city, region, latitude, longitude, resolved, provider)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (ip) DO UPDATE SET
                country = EXCLUDED.country, country_code = EXCLUDED.country_code,
                city = EXCLUDED.city, region = EXCLUDED.region,
                latitude = EXCLUDED.latitude, longitude = EXCLUDED.longitude,
                resolved = EXCLUDED.resolved, provider = EXCLUDED.provider
            """,
            (normalized_ip, country, country_code, city, region, latitude, longitude, bool(country), "ipwho.is"),
        )
        return self._location_from_row(
            {
                "country": country,
                "country_code": country_code,
                "city": city,
                "region": region,
                "latitude": latitude,
                "longitude": longitude,
                "resolved": bool(country),
            }
        )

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

    def markers(self) -> dict[str, Any]:
        """Per-IOC threat markers for the live threat map.

        Only IP indicators that resolve to real coordinates are returned; every
        field is read from persisted findings and the geo cache. Nothing is
        fabricated or randomly placed.
        """
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            self._init_schema(conn)
            rows = conn.execute(
                """
                SELECT indicator_value, indicator_type, source_name,
                       risk_score, severity, event_id, created_at
                FROM findings
                WHERE indicator_type = ANY(%s)
                ORDER BY created_at DESC, id DESC
                """,
                (list(IP_TYPES),),
            ).fetchall()
            best: dict[str, dict[str, Any]] = {}
            for row in rows:
                location = self.resolve(str(row["indicator_value"]), conn)
                if not location:
                    continue
                marker = {
                    "id": f"ip:{row['indicator_value']}",
                    "ioc": str(row["indicator_value"]),
                    "type": str(row["indicator_type"]),
                    "severity": str(row["severity"]),
                    "risk_score": _risk_to_percent(row["risk_score"]),
                    "source": str(row["source_name"]),
                    "event_id": str(row["event_id"]),
                    "country": location["country"],
                    "country_code": location["country_code"],
                    "city": location["city"],
                    "region": location["region"],
                    "latitude": location["latitude"],
                    "longitude": location["longitude"],
                    "detected_at": row["created_at"].isoformat() if isinstance(row["created_at"], datetime) else str(row["created_at"]),
                }
                current = best.get(row["indicator_value"])
                if current is None or marker["risk_score"] > current["risk_score"]:
                    best[row["indicator_value"]] = marker
            conn.commit()
        markers = [best[ip] for ip in sorted(best, key=lambda ip: best[ip]["risk_score"], reverse=True)]
        return {
            "provider": "ipwho.is" if self._enabled else None,
            "note": "Public IP indicators are resolved through ipwho.is and cached locally." if self._enabled else "GeoIP is disabled; set GEOIP_ENABLED=true to resolve public IP indicators.",
            "count": len(markers),
            "markers": markers,
        }


def _risk_to_percent(value: Any) -> int | None:
    if value is None:
        return None
    return round(float(value) * 100)
