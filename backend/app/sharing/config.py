"""Configuration for the STIX export and TAXII 2.1 server."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class SharingSettings(BaseSettings):
    """Configuration shared by the STIX mapping/export and TAXII server.

    Values are read from environment variables (``TAXII_`` prefix) and an
    optional ``.env`` file.
    """

    model_config = SettingsConfigDict(
        env_file=".env", env_prefix="TAXII_", extra="ignore"
    )

    enabled: bool = True

    #: Server identity used for the STIX ``identity`` objects and the TAXII
    #: discovery/title fields.
    identity_name: str = "OSINT CTI Platform"
    identity_description: str = "Open-source intelligence platform sharing STIX 2.1"
    identity_class: str = "organization"

    #: TAXII 2.1 API root path (must differ from the discovery path ``/taxii/``).
    api_root_path: str = "/osint-cti/"
    api_root_title: str = "OSINT CTI Platform TAXII"
    api_root_description: str = "Primary TAXII 2.1 API root"
    max_content_length: int = 10_000_000

    #: Single collection exposing all published intelligence.
    collection_id: str = "osint-cti-intelligence"
    collection_title: str = "OSINT CTI Intelligence"
    collection_description: str = (
        "Indicators, vulnerabilities and observations collected by the platform"
    )

    #: Optional shared API key; when empty the server does not enforce auth
    #: (matching the platform-wide known limitation).
    api_key: str = ""

    #: Default page size for objects/manifest pagination.
    default_page_size: int = 100


settings = SharingSettings()


__all__ = ["SharingSettings", "settings"]