from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    app_env: str = "development"
    redis_host: str = "redis"
    redis_port: int = 6379
    postgres_url: str = "postgresql://cti:cti@postgres:5432/cti"
    neo4j_uri: str = "bolt://neo4j:7687"
    tor_socks_url: str = "socks5h://tor:9050"

settings = Settings()
