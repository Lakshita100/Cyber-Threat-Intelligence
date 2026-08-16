from datetime import datetime
from hashlib import sha256
from urllib.parse import urljoin

from selectolax.parser import HTMLParser

from .errors import ParseError
from .models import WebPageRecord


class ClearwebParser:
    """Parses clear-web HTML into a structured WebPageRecord.

    Parsing is non-executing: selectolax only reads the HTML as data and
    never evaluates script content.
    """

    def parse(self, html: str, source_url: str) -> WebPageRecord:
        try:
            tree = HTMLParser(html)
        except Exception as exc:
            raise ParseError(f"failed to parse content from {source_url!r}") from exc

        return WebPageRecord(
            record_id=self._extract_record_id(tree),
            title=self._extract_title(tree),
            author=self._extract_author(tree),
            published_at=self._extract_published_at(tree),
            description=self._extract_description(tree),
            source_url=source_url,
            canonical_url=self._extract_canonical_url(tree, source_url),
            content=self._extract_content(tree),
            links=self._extract_links(tree, source_url),
            raw_content=html,
        )

    def _extract_record_id(self, tree: HTMLParser) -> str:
        """Derive a stable, opaque record id from page content."""
        body = tree.body
        text = body.text(deep=True, separator="\n") if body else ""
        digest = sha256(text.encode("utf-8")).hexdigest()
        return f"cw-{digest[:16]}"

    def _extract_title(self, tree: HTMLParser) -> str:
        """Extract page title with fallback chain."""
        og = tree.css_first('meta[property="og:title"]')
        if og is not None:
            content = og.attributes.get("content", "")
            if content:
                return content.strip()

        node = tree.css_first("title")
        if node is not None:
            title = node.text(deep=True).strip()
            if title:
                return title

        h1 = tree.css_first("h1")
        if h1 is not None:
            title = h1.text(deep=True).strip()
            if title:
                return title

        return ""

    def _extract_content(self, tree: HTMLParser) -> str:
        """Extract main article content with cascading fallback."""
        content = self._extract_from_semantic(tree, "article")
        if content:
            return content

        content = self._extract_from_semantic(tree, "main")
        if content:
            return content

        content = self._extract_from_role(tree)
        if content:
            return content

        content = self._extract_from_classes(tree)
        if content:
            return content

        return self._extract_from_body(tree)

    def _extract_from_semantic(self, tree: HTMLParser, tag: str) -> str:
        """Extract text from a semantic HTML element (article, main)."""
        node = tree.css_first(tag)
        if node is None:
            return ""
        return node.text(deep=True, separator="\n").strip()

    def _extract_from_role(self, tree: HTMLParser) -> str:
        """Extract text from elements with role='main'."""
        node = tree.css_first('[role="main"]')
        if node is None:
            return ""
        return node.text(deep=True, separator="\n").strip()

    def _extract_from_classes(self, tree: HTMLParser) -> str:
        """Extract text from common CMS class patterns."""
        selectors = [
            ".article-body",
            ".post-content",
            ".entry-content",
            ".article-content",
            ".story-body",
            "#content",
            "#article",
            "#main-content",
        ]
        for selector in selectors:
            node = tree.css_first(selector)
            if node is not None:
                text = node.text(deep=True, separator="\n").strip()
                if text:
                    return text
        return ""

    def _extract_from_body(self, tree: HTMLParser) -> str:
        """Fallback: extract all text from body."""
        body = tree.body
        if body is None:
            return ""
        return body.text(deep=True, separator="\n").strip()

    def _extract_author(self, tree: HTMLParser) -> str:
        """Extract article author."""
        for selector in [
            'meta[name="author"]',
            'meta[property="article:author"]',
            'meta[property="og:article:author"]',
        ]:
            node = tree.css_first(selector)
            if node is not None:
                content = node.attributes.get("content", "")
                if content:
                    return content.strip()

        for selector in [
            'a[rel="author"]',
            ".author-name",
            ".author",
            "[data-author]",
        ]:
            node = tree.css_first(selector)
            if node is not None:
                author = node.text(deep=True).strip()
                if author:
                    return author

        return ""

    def _extract_published_at(self, tree: HTMLParser) -> datetime | None:
        """Extract publication date."""
        candidates = [
            'time[datetime]',
            'meta[property="article:published_time"]',
            'meta[property="og:article:published_time"]',
            'meta[name="date"]',
            'meta[name="publish-date"]',
            'meta[name="pubdate"]',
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

    def _extract_description(self, tree: HTMLParser) -> str:
        """Extract page description from meta tags."""
        for selector in [
            'meta[property="og:description"]',
            'meta[name="description"]',
            'meta[name="twitter:description"]',
        ]:
            node = tree.css_first(selector)
            if node is not None:
                content = node.attributes.get("content", "")
                if content:
                    return content.strip()
        return ""

    def _extract_canonical_url(self, tree: HTMLParser, source_url: str) -> str:
        """Extract canonical URL, falling back to source_url."""
        node = tree.css_first('link[rel="canonical"]')
        if node is not None:
            href = node.attributes.get("href", "")
            if href:
                return urljoin(source_url, href)

        node = tree.css_first('meta[property="og:url"]')
        if node is not None:
            content = node.attributes.get("content", "")
            if content:
                return urljoin(source_url, content)

        return source_url

    def _extract_links(self, tree: HTMLParser, source_url: str) -> list[str]:
        """Extract all <a href> links from the page."""
        links: list[str] = []
        for node in tree.css("a[href]"):
            href = (node.attributes.get("href") or "").strip()
            if href and href not in links:
                absolute = urljoin(source_url, href)
                links.append(absolute)
        return links[:50]


__all__ = ["ClearwebParser"]
