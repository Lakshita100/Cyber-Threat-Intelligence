from datetime import datetime
from hashlib import sha256

from selectolax.parser import HTMLParser

from .errors import ParseError
from .models import PasteRecord


class DarknetPasteParser:
    """Parses collected paste HTML into a ``PasteRecord``.

    Parsing is non-executing: selectolax only reads the HTML as data and never
    evaluates script content.
    """

    def parse(self, html: str, source_url: str) -> PasteRecord:
        try:
            tree = HTMLParser(html)
        except Exception as exc:
            raise ParseError(f"failed to parse content from {source_url!r}") from exc

        body = tree.body
        text = body.text(deep=True, separator="\n") if body else ""

        return PasteRecord(
            record_id=self._extract_record_id(tree, text),
            title=self._extract_title(tree),
            author=self._extract_author(tree),
            published_at=self._extract_published_at(tree),
            source_url=source_url,
            content=text,
            raw_content=html,
        )

    def _extract_record_id(
        self,
        tree: HTMLParser,
        text: str,
    ) -> str:
        """Derive a stable, opaque record id.

        A digest is used instead of raw content so that unsanitized source
        text is never exposed in the record or logs.
        """
        digest = sha256(text.encode("utf-8")).hexdigest()
        return f"dp-{digest[:16]}"

    def _extract_title(self, tree: HTMLParser) -> str:
        node = tree.css_first("title")
        if node is not None:
            title = node.text(deep=True).strip()
            if title:
                return title

        og = tree.css_first('meta[property="og:title"]')
        if og is not None:
            content = og.attributes.get("content", "")
            if content:
                return content.strip()

        return ""

    def _extract_author(self, tree: HTMLParser) -> str:
        node = tree.css_first('meta[name="author"]')
        if node is not None:
            content = node.attributes.get("content", "")
            if content:
                return content.strip()

        rel = tree.css_first('a[rel="author"], .author, [data-author]')
        if rel is not None:
            author = rel.text(deep=True).strip()
            if author:
                return author

        return ""

    def _extract_published_at(self, tree: HTMLParser) -> datetime | None:
        candidates = [
            'time[datetime]',
            'meta[property="article:published_time"]',
            'meta[name="date"]',
        ]
        for selector in candidates:
            node = tree.css_first(selector)
            if node is None:
                continue
            value = node.attributes.get("datetime") or node.attributes.get("content")
            if not value:
                continue
            try:
                return datetime.fromisoformat(value)
            except ValueError:
                continue
        return None


__all__ = ["DarknetPasteParser"]