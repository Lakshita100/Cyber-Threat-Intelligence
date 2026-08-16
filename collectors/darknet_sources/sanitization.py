"""Sanitization pipeline for hostile Darknet content.

Reuses the tested ``DarknetPasteSanitizer`` from the collector package and
adds a structured pipeline that keeps raw and sanitized content separate.
"""

from dataclasses import dataclass
from hashlib import sha256

from collectors.darknet_paste.sanitizer import DarknetPasteSanitizer


@dataclass
class SanitizedDocument:
    """Result of the sanitization pipeline."""

    content_clean: str
    content_hash: str
    raw_content_hash: str


class SanitizationPipeline:
    """Converts untrusted raw HTML into safe normalized text.

    Input is treated as hostile data: executable tags, forms, external
    resources, inline handlers and dangerous URL schemes are removed. Nothing
    is executed or rendered. Raw content is never mixed into the sanitized
    output.
    """

    def __init__(self, sanitizer: DarknetPasteSanitizer | None = None) -> None:
        self._sanitizer = sanitizer or DarknetPasteSanitizer()

    def run(self, raw_html: str) -> SanitizedDocument:
        content_clean = self._sanitizer.sanitize(raw_html)
        return SanitizedDocument(
            content_clean=content_clean,
            content_hash=sha256(content_clean.encode("utf-8")).hexdigest(),
            raw_content_hash=sha256(raw_html.encode("utf-8")).hexdigest(),
        )


__all__ = ["SanitizationPipeline", "SanitizedDocument"]