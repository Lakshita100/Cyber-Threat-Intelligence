from pydantic_settings import BaseSettings, SettingsConfigDict


class DarknetSourcesSettings(BaseSettings):
    """Configuration for the resilient Darknet Paste source subsystem.

    Values are read from environment variables (prefix ``DARKNET_SOURCES_``)
    and an optional ``.env`` file. Nothing source-specific is hard-coded;
    every URL, proxy, threshold and queue name is configurable.
    """

    model_config = SettingsConfigDict(
        env_file=".env", env_prefix="DARKNET_SOURCES_", extra="ignore"
    )

    # --- transport ---
    tor_socks_url: str = "socks5h://tor:9050"
    tor_check_timeout_seconds: float = 5.0
    request_timeout_seconds: float = 60.0
    max_response_size_bytes: int = 5_000_000
    max_retries: int = 3
    retry_backoff_seconds: float = 2.0

    # --- persistence (shared PostgreSQL registry) ---
    postgres_url: str = "postgresql://cti:cti@postgres:5432/cti"

    # --- ingestion queue ---
    redis_host: str = "redis"
    redis_port: int = 6379
    redis_queue: str = "cti:ingestion:events"
    redis_connect_timeout_seconds: float = 5.0
    redis_timeout_seconds: float = 30.0

    # --- source health ---
    degrade_after_failures: int = 3
    offline_after_failures: int = 6
    recovery_successes: int = 1
    crawl_interval_seconds: float = 300.0
    discovery_interval_seconds: float = 3600.0

    # --- discovery ---
    seed_urls: list[str] = []
    seed_file_path: str = ""
    enabled_discovery_providers: list[str] = ["configured", "seed_file"]
    #: When true, sources proposed by trusted seed providers are promoted
    #: straight to ACTIVE instead of waiting for operator confirmation.
    auto_activate_seed_sources: bool = False

    # --- migration ---
    title_similarity_threshold: float = 0.75
    fingerprint_match_threshold: float = 0.6
    migration_confidence_threshold: float = 0.7

    # --- collector metadata ---
    collector_version: str = "0.1.0"