"""Evidence-preserving document and extraction models."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class EvidenceSpan(BaseModel):
    """Provenance for a single extracted fact.

    Every extracted indicator retains where it came from, how it was found,
    and what the raw evidence was. Extraction never implies malice.
    """

    indicator_type: str
    value: str
    normalized_value: str = ""
    defanged_value: str = ""
    evidence_span: str = ""
    evidence_start: int = -1
    evidence_end: int = -1
    extraction_method: str = ""
    confidence: float = Field(default=0.0, ge=0, le=1)
    raw_reference: str = ""


class ExtractedIndicator(BaseModel):
    """An extracted indicator with its canonical and defanged representations."""

    type: str
    value: str
    normalized_value: str = ""
    defanged_value: str = ""
    confidence: float = Field(default=0.0, ge=0, le=1)
    evidence: EvidenceSpan = Field(default_factory=EvidenceSpan)


class ParsedDocument(BaseModel):
    """Normalized structured output of a parser."""

    record_id: str = ""
    title: str = ""
    author: str = ""
    published_at: datetime | None = None
    source_url: str = ""
    content: str = ""
    links: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class SourceDocument(BaseModel):
    """A sanitized document from a source with full provenance.

    Keeps raw and sanitized content separate; retains the collection
    context and evidence for everything extracted from it.
    """

    document_id: str
    source_id: str
    source_url: str = ""
    collected_at: datetime
    published_at: datetime | None = None
    title: str = ""
    author: str = ""
    content_clean: str = ""
    content_hash: str = ""
    raw_content_hash: str = ""
    indicators: list[ExtractedIndicator] = Field(default_factory=list)
    parser_type: str = "generic_paste"
    raw_reference: str = ""


__all__ = [
    "EvidenceSpan",
    "ExtractedIndicator",
    "ParsedDocument",
    "SourceDocument",
]