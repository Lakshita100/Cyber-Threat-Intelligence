from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Global API settings, read from environment variables and ``.env``.

    Mirrors the env_file=".env" convention used by the collector, ingestion,
    enrichment, persistence and TAXII settings classes.
    """

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_env: str = "development"
    redis_host: str = "redis"
    redis_port: int = 6379
    postgres_url: str = "postgresql://cti:cti@postgres:5432/cti"
    neo4j_uri: str = "bolt://neo4j:7687"
    neo4j_username: str = "neo4j"
    neo4j_password: str = "change-me"
    tor_socks_url: str = "socks5h://tor:9050"

    #: Shared API key for admin (mutation) endpoints. Empty disables auth.
    api_key: str = ""
    #: Per-client-IP limit for admin mutations, per minute.
    api_admin_rate_limit_per_minute: int = 30
    geoip_enabled: bool = True
    geoip_base_url: str = "https://ipwho.is"

settings = Settings()
