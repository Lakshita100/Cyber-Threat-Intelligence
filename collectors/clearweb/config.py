from pydantic_settings import BaseSettings, SettingsConfigDict


class ClearwebSettings(BaseSettings):
    """Configuration for the Generic Clear Web Collector.

    Values are read from environment variables and an optional ``.env`` file.
    """

    model_config = SettingsConfigDict(env_file=".env", env_prefix="CLEARWEB_", extra="ignore")

    collector_version: str = "0.1.0"

    redis_host: str = "redis"
    redis_port: int = 6379
    redis_queue: str = "cti:ingestion:events"

    request_timeout_seconds: float = 30.0
    max_response_size_bytes: int = 5_000_000
    max_retries: int = 3
    retry_backoff_seconds: float = 2.0

    seed_urls: list[str] = []
