from pydantic_settings import BaseSettings, SettingsConfigDict


class DarknetForumSettings(BaseSettings):
    """Configuration for the Darknet Forum collector.

    Values are read from environment variables (``DARKNET_FORUM_`` prefix)
    and an optional ``.env`` file.
    """

    model_config = SettingsConfigDict(
        env_file=".env", env_prefix="DARKNET_FORUM_", extra="ignore"
    )

    collector_version: str = "0.1.0"

    #: Master switch; when false the beat task skips collection entirely.
    enabled: bool = True

    tor_socks_url: str = "socks5h://tor:9050"
    tor_check_timeout_seconds: float = 5.0

    redis_host: str = "redis"
    redis_port: int = 6379
    redis_queue: str = "cti:ingestion:events"
    redis_dedup_key: str = "cti:dedup:darknet_forum_hashes"
    redis_connect_timeout_seconds: float = 5.0
    redis_timeout_seconds: float = 30.0

    request_timeout_seconds: float = 45.0
    max_response_size_bytes: int = 5_000_000
    max_retries: int = 3
    retry_backoff_seconds: float = 2.0

    #: JSON array of onion forum URLs, e.g. ["http://forum.onion/"]. Names are
    #: derived from the forum hostname.
    forum_urls: list[str] = []
    #: Optional JSON array of {"name": ..., "url": ...} for explicit source
    #: identities; overrides ``forum_urls`` when both are set.
    forums: list[dict[str, str]] = []
    #: When set and no explicit ``forums``/``forum_urls`` are configured, the
    #: collector discovers candidate onion forum pages by querying the built-in
    #: onion search engines (ported from the archived "robin" tool) with this
    #: query, then fetches and parses the discovered pages.
    search_query: str = ""
    #: Upper bound on discovered forum pages fetched per run.
    max_discovered_pages: int = 5
    #: Upper bound on the number of pages followed per forum per run. The
    #: collector only follows same-host pagination links, so this caps the
    #: crawl and prevents uncontrolled crawling.
    max_pages_per_forum: int = 3
    #: How often Celery Beat runs this collector.
    schedule_interval_seconds: float = 3600.0


__all__ = ["DarknetForumSettings"]