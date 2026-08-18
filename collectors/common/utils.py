import hashlib
import json
from typing import Any


def run_collector(
    collector: Any,
    *,
    logger: Any,
    task_name: str,
    collector_name: str,
    expected_error: type[Exception],
) -> int:
    """Run a collector task with graceful error isolation.

    Expected collector errors (network failures, unreachable sources,
    publish problems) are logged with full context and converted into a
    ``0`` result so the beat task never fails hard and other collectors keep
    running. Unexpected exceptions still propagate and surface as task
    failures, so real defects are never silently hidden.

    Logged context identifies the collector, the task, the error type and
    that the collector's bounded retry policy was already exhausted.
    """
    try:
        return int(collector.run())
    except expected_error as exc:
        logger.warning(
            "collector_task_failed",
            collector=collector_name,
            task=task_name,
            error_type=type(exc).__name__,
            retries_exhausted=True,
            error=str(exc),
        )
        return 0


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
