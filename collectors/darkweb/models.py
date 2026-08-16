from pydantic import BaseModel, Field

from app.models.events import Indicator

DARKWEB_SOURCE_NAME = "darkweb"
DARKWEB_SOURCE_TYPE = "darkweb"


class SearchEngine(BaseModel):
    """A configured onion search engine URL template."""

    name: str
    url: str


class SearchResult(BaseModel):
    """A single onion link discovered by an onion search engine."""

    title: str = ""
    link: str
    engine: str = ""
    query: str = ""


class OnionPageRecord(BaseModel):
    """Structured data extracted from a scraped onion page."""

    record_id: str
    title: str = ""
    query: str = ""
    engine: str = ""
    source_url: str
    content: str
    links: list[str] = Field(default_factory=list)
    indicators: list[Indicator] = Field(default_factory=list)


__all__ = [
    "DARKWEB_SOURCE_NAME",
    "DARKWEB_SOURCE_TYPE",
    "OnionPageRecord",
    "SearchEngine",
    "SearchResult",
]