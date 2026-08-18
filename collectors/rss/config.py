from pydantic_settings import BaseSettings, SettingsConfigDict


class RssSettings(BaseSettings):
    """Configuration for the RSS / security-blog collector.

    Values are read from environment variables (``RSS_`` prefix) and an
    optional ``.env`` file.
    """

    model_config = SettingsConfigDict(env_file=".env", env_prefix="RSS_", extra="ignore")

    collector_version: str = "0.1.0"

    #: Master switch; when false the beat task skips collection entirely.
    enabled: bool = True

    redis_host: str = "redis"
    redis_port: int = 6379
    redis_queue: str = "cti:ingestion:events"
    redis_dedup_key: str = "cti:dedup:rss_hashes"
    redis_connect_timeout_seconds: float = 5.0
    redis_timeout_seconds: float = 30.0

    request_timeout_seconds: float = 30.0
    max_response_size_bytes: int = 5_000_000
    max_retries: int = 3
    retry_backoff_seconds: float = 2.0

    #: JSON array of feed URLs, e.g. ["https://example.com/rss"]. Feed names
    #: are derived from the feed metadata / hostname.
    feed_urls: list[str] = []
    #: Optional JSON array of {"name": ..., "url": ...} for explicit source
    #: identities; overrides ``feed_urls`` when both are set.
    feeds: list[dict[str, str]] = []
    #: How often Celery Beat runs this collector.
    schedule_interval_seconds: float = 1800.0


__all__ = ["RssSettings"]