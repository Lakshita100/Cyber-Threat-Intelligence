import hashlib
import json
from typing import Any


def defang_ip(ip: str) -> str:
    """Defangs IPv4 and IPv6 addresses by placing dots/colons in brackets."""
    if ":" in ip:
        return ip.replace(":", "[:]")
    return ip.replace(".", "[.]")


def defang_domain(domain: str) -> str:
    """Defangs domain names by placing dots in brackets."""
    return domain.replace(".", "[.]")


def compute_hash(record: dict[str, Any]) -> str:
    """Generates a deterministic SHA-256 hash string for a dictionary record."""
    serialized = json.dumps(record, sort_keys=True, default=str)
    digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
    return f"sha256:{digest}"
