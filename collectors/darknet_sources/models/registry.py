"""Source lifecycle enums and registry records."""

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class SourceStatus(str, Enum):  # noqa: UP042 - keep (str, Enum); changing base class risks pydantic enum behavior
    DISCOVERED = "DISCOVERED"
    VALIDATING = "VALIDATING"
    ACTIVE = "ACTIVE"
    DEGRADED = "DEGRADED"
    OFFLINE = "OFFLINE"
    MIGRATION_CANDIDATE = "MIGRATION_CANDIDATE"
    MIGRATED = "MIGRATED"
    BLOCKED = "BLOCKED"
    DISABLED = "DISABLED"


class SourceType(str, Enum):  # noqa: UP042 - keep (str, Enum); changing base class risks pydantic enum behavior
    PASTE = "paste"
    FORUM = "forum"
    MARKETPLACE = "marketplace"
    CHAT = "chat"
    UNKNOWN = "unknown"


class SourceCandidate(BaseModel):
    """A candidate source proposed by a discovery provider.

    Candidates carry enough metadata to be validated without being trusted.
    """

    candidate_id: str
    candidate_url: str
    normalized_url: str = ""
    onion_address: str = ""
    discovery_method: str
    discovered_at: datetime
    discovery_confidence: float = Field(default=0.0, ge=0, le=1)
    source_type_hint: SourceType = SourceType.UNKNOWN
    parser_type_hint: str = "generic_paste"
    evidence: dict[str, Any] = Field(default_factory=dict)


class SourceRecord(BaseModel):
    """A logical source in the registry.

    A logical source may own multiple historical addresses; ``current_url``
    is the address the crawler should use right now.
    """

    source_id: str
    source_type: SourceType = SourceType.UNKNOWN
    current_url: str
    normalized_url: str = ""
    onion_address: str = ""
    parser_type: str = "generic_paste"
    status: SourceStatus = SourceStatus.DISCOVERED
    discovery_method: str = ""
    confidence: float = Field(default=0.0, ge=0, le=1)

    first_seen: datetime
    last_seen: datetime | None = None
    last_success: datetime | None = None
    last_failure: datetime | None = None
    failure_count: int = 0
    consecutive_failures: int = 0
    last_error: str = ""
    content_fingerprint: str = ""
    source_fingerprint: str = ""

    created_at: datetime
    updated_at: datetime


class ValidationResult(BaseModel):
    """Structured outcome of candidate validation.

    ``valid`` describes whether the candidate passed passive checks; it does
    not by itself mark the source as trusted.
    """

    valid: bool
    reason: str = ""
    confidence: float = Field(default=0.0, ge=0, le=1)
    source_type: SourceType = SourceType.UNKNOWN
    parser_type: str = "generic_paste"
    evidence: dict[str, Any] = Field(default_factory=dict)


__all__ = [
    "SourceCandidate",
    "SourceRecord",
    "SourceStatus",
    "SourceType",
    "ValidationResult",
]