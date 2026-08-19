from pydantic_settings import BaseSettings, SettingsConfigDict


class DarknetPasteSettings(BaseSettings):
    """Configuration for the Darknet Paste Sites collector.

    Values are read from environment variables and an optional ``.env`` file.
    """

    model_config = SettingsConfigDict(env_file=".env", env_prefix="DARKNET_PASTE_", extra="ignore")

    collector_version: str = "0.1.0"
    enabled: bool = True
    schedule_interval_seconds: float = 3600.0

    tor_socks_url: str = "socks5h://tor:9050"
    tor_check_timeout_seconds: float = 5.0

    redis_host: str = "redis"
    redis_port: int = 6379
    redis_queue: str = "cti:ingestion:events"
    redis_dedup_key: str = "cti:dedup:paste_hashes"
    redis_connect_timeout_seconds: float = 5.0
    redis_timeout_seconds: float = 30.0

    request_timeout_seconds: float = 30.0
    max_response_size_bytes: int = 5_000_000
    max_retries: int = 3
    retry_backoff_seconds: float = 2.0

    seed_urls: list[str] = []
    max_content_length: int = 1_000_000
