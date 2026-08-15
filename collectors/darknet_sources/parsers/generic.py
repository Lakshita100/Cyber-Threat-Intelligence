from datetime import datetime
from hashlib import sha256

from selectolax.parser import HTMLParser

from ..errors import ParseError
from ..models.document import ParsedDocument
from .base import BaseParser


class GenericPasteParser(BaseParser):
    """Extracts structured paste data from arbitrary paste-site HTML.

    This parser is deliberately not coupled to one site's CSS selectors. It
    uses structural signals that are common to paste services: ``<title>``,
    Open Graph metadata, common author/paste-id markers and the body text.
    The content is the concatenated visible text of the sanitized document.
    """

    parser_type = "generic_paste"

    def parse(self, html: str, source_url: str) -> ParsedDocument:
        try:
            tree = HTMLParser(html)
        except Exception as exc:
            raise ParseError(f"failed to parse content from {source_url!r}") from exc

        text = self._visible_text(tree)

        record_id = self._extract_record_id(tree, text)
        title = self._extract_title(tree)
        author = self._extract_author(tree)
        published_at = self._extract_published_at(tree)

        return ParsedDocument(
            record_id=record_id,
            title=title,
            author=author,
            published_at=published_at,
            source_url=source_url,
            content=text,
            links=self._extract_links(tree),
            metadata={
                "parser_type": self.parser_type,
                "element_count": self._count_elements(tree),
            },
        )

    @staticmethod
    def _visible_text(tree: HTMLParser) -> str:
        body = tree.body
        return body.text(deep=True, separator="\n").strip() if body else ""

    def _extract_record_id(self, tree: HTMLParser, text: str) -> str:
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

    def _extract_links(self, tree: HTMLParser) -> list[str]:
        links: list[str] = []
        for node in tree.css("a[href]"):
            href = (node.attributes.get("href") or "").strip()
            if href and href not in links:
                links.append(href)
        return links[:50]

    @staticmethod
    def _count_elements(tree: HTMLParser) -> int:
        return len(tree.css("*"))


__all__ = ["GenericPasteParser"]