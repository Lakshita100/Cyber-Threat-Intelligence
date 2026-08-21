from pydantic_settings import BaseSettings, SettingsConfigDict


class IngestionSettings(BaseSettings):
    """Configuration for the Celery/Redis ingestion boundary.

    Values are read from environment variables and an optional ``.env`` file.
    """

    model_config = SettingsConfigDict(
        env_file=".env", env_prefix="INGESTION_", extra="ignore"
    )

    redis_host: str = "redis"
    redis_port: int = 6379
    redis_db: int = 0
    redis_connect_timeout_seconds: float = 5.0
    redis_timeout_seconds: float = 30.0

    #: Raw queue written by collectors (RPUSH). See collector publishers.
    source_queue: str = "cti:ingestion:events"
    #: Payloads that permanently fail processing are pushed here (dead letter).
    dead_letter_queue: str = "cti:ingestion:dead_letter"
    #: Celery queue that carries normalized events into processing workers.
    celery_queue: str = "cti.ingestion"
    #: How often the dispatcher drains the raw collector queue.
    poll_interval_seconds: float = 5.0

    @property
    def redis_url(self) -> str:
        return f"redis://{self.redis_host}:{self.redis_port}/{self.redis_db}"
