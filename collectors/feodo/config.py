from pydantic_settings import BaseSettings, SettingsConfigDict

FEODO_DEFAULT_FEED_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"


class FeodoSettings(BaseSettings):
    """Configuration for the Feodo Tracker collector.

    Values are read from environment variables (``FEODO_`` prefix) and an
    optional ``.env`` file.
    """

    model_config = SettingsConfigDict(env_file=".env", env_prefix="FEODO_", extra="ignore")

    collector_version: str = "0.1.0"

    #: Master switch; when false the beat task skips collection entirely.
    enabled: bool = True

    feed_url: str = FEODO_DEFAULT_FEED_URL
    request_timeout_seconds: float = 10.0
    max_retries: int = 3
    retry_backoff_seconds: float = 2.0

    redis_host: str = "redis"
    redis_port: int = 6379
    redis_queue: str = "cti:ingestion:events"
    redis_dedup_key: str = "cti:dedup:feodo_hashes"
    redis_connect_timeout_seconds: float = 5.0
    redis_timeout_seconds: float = 30.0

    #: How often Celery Beat runs this collector.
    schedule_interval_seconds: float = 3600.0


__all__ = ["FEODO_DEFAULT_FEED_URL", "FeodoSettings"]