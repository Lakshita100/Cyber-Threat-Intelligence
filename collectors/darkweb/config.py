from pydantic_settings import BaseSettings, SettingsConfigDict


class DarkwebSettings(BaseSettings):
    """Configuration for the Dark Web Search collector.

    Values are read from environment variables (prefix ``DARKWEB_``) and an
    optional ``.env`` file.
    """

    model_config = SettingsConfigDict(env_file=".env", env_prefix="DARKWEB_", extra="ignore")

    collector_version: str = "0.1.0"

    #: Master switch; when false the beat task skips collection entirely.
    enabled: bool = True

    tor_socks_url: str = "socks5h://tor:9050"
    tor_check_timeout_seconds: float = 5.0

    redis_host: str = "redis"
    redis_port: int = 6379
    redis_queue: str = "cti:ingestion:events"
    redis_dedup_key: str = "cti:dedup:darkweb_hashes"
    redis_connect_timeout_seconds: float = 5.0
    redis_timeout_seconds: float = 30.0

    request_timeout_seconds: float = 45.0
    max_response_size_bytes: int = 5_000_000
    max_retries: int = 3
    retry_backoff_seconds: float = 2.0

    # Query issued against the configured onion search engines.
    search_query: str = ""
    # JSON array of {"name": ..., "url": ...} overriding the built-in engine
    # list. Each URL template must contain a {query} placeholder.
    search_engines: list[dict[str, str]] = []
    search_max_workers: int = 4
    max_search_results: int = 50
    max_scrape_urls: int = 10
    #: How often Celery Beat runs this collector.
    schedule_interval_seconds: float = 86400.0