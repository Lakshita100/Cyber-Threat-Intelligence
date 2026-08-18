from pydantic_settings import BaseSettings, SettingsConfigDict


class OtxSettings(BaseSettings):
    """Configuration for the AlienVault OTX collector.

    Values are read from environment variables (``OTX_`` prefix) and an
    optional ``.env`` file.
    """

    model_config = SettingsConfigDict(env_file=".env", env_prefix="OTX_", extra="ignore")

    collector_version: str = "0.1.0"

    #: Master switch; when false the beat task skips collection entirely.
    enabled: bool = True

    api_key: str = ""
    api_base_url: str = "https://otx.alienvault.com/api/v1/pulses/subscribed"
    page_size: int = 50
    max_pages: int = 10

    redis_host: str = "redis"
    redis_port: int = 6379
    redis_queue: str = "cti:ingestion:events"
    redis_dedup_key: str = "cti:dedup:otx_hashes"
    redis_connect_timeout_seconds: float = 5.0
    redis_timeout_seconds: float = 30.0

    request_timeout_seconds: float = 30.0
    max_retries: int = 3
    retry_backoff_seconds: float = 2.0
    #: How often Celery Beat runs this collector.
    schedule_interval_seconds: float = 3600.0


__all__ = ["OtxSettings"]