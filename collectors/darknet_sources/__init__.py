"""Resilient Darknet Paste source subsystem.

Collection subsystem responsible for reliable collection, normalization,
sanitization, source lifecycle management and evidence preservation for
Darknet Paste sources. Independent from downstream AI, scoring and graph
logic.
"""

from .config import DarknetSourcesSettings
from .models.registry import (
    SourceCandidate,
    SourceRecord,
    SourceStatus,
    ValidationResult,
)

__all__ = [
    "DarknetSourcesSettings",
    "SourceCandidate",
    "SourceRecord",
    "SourceStatus",
    "ValidationResult",
]