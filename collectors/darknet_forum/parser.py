"""Structural parser for onion forum pages.

Parsing is non-executing: selectolax only reads the HTML as data and never
evaluates script content. The parser is deliberately heuristic because onion
forums run on heterogeneous engines; it looks for common post/message
containers and per-post author/date/link markers.
"""

from datetime import datetime
from urllib.parse import urljoin

from selectolax.parser import HTMLParser

from .errors import ParseError
from .models import ForumPage, ForumPost

# Containers that commonly wrap a single forum post, most specific first.
_POST_SELECTORS = (
    "article",
    ".forum-post",
    ".postbody",
    ".post-body",
    ".message",
    ".comment",
    ".entry-content",
    ".post",
)

_AUTHOR_SELECTORS = (
    ".post-author",
    ".postauthor",
    ".author",
    ".username",
    ".poster",
    ".user",
    "[data-author]",
)

_DATE_SELECTORS = (
    "time[datetime]",
    ".post-date",
    ".postdate",
    ".date",
    ".timestamp",
)

_NEXT_LINK_SELECTORS = (
    'a[rel="next"]',
    "a.next",
    ".next a",
    'a[aria-label="Next page"]',
)

_MAX_POSTS_PER_PAGE = 200


class ForumParser:
    """Parses a forum listing page into a ``ForumPage`` of posts."""

    def parse(
        self,
        html: str,
        page_url: str,
        *,
        forum_name: str = "",
        forum_url: str = "",
    ) -> ForumPage:
        try:
            tree = HTMLParser(html)
        except Exception as exc:
            raise ParseError(f"failed to parse content from {page_url!r}") from exc

        thread_title = self._extract_thread_title(tree)
        posts: list[ForumPost] = []
        seen: set[str] = set()

        for selector in _POST_SELECTORS:
            for node in tree.css(selector):
                if len(posts) >= _MAX_POSTS_PER_PAGE:
                    break
                post = self._extract_post(
                    node,
                    page_url=page_url,
                    thread_title=thread_title,
                    forum_name=forum_name,
                    forum_url=forum_url,
                )
                if post is None:
                    continue
                if post.content in seen:
                    continue
                seen.add(post.content)
                posts.append(post)
            if posts:
                break

        return ForumPage(
            page_url=page_url,
            thread_title=thread_title,
            posts=posts,
            next_url=self._extract_next_url(tree, page_url),
        )

    def _extract_thread_title(self, tree: HTMLParser) -> str:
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
        h1 = tree.css_first("h1")
        if h1 is not None:
            title = h1.text(deep=True).strip()
            if title:
                return title
        return ""

    def _extract_post(
        self,
        node,
        *,
        page_url: str,
        thread_title: str,
        forum_name: str,
        forum_url: str,
    ) -> ForumPost | None:
        content = node.text(deep=True, separator="\n").strip()
        if not content:
            return None
        if len(content) < 8:
            return None

        author = ""
        for selector in _AUTHOR_SELECTORS:
            author_node = node.css_first(selector)
            if author_node is None:
                continue
            author = author_node.text(deep=True).strip()
            if author:
                break

        published_at = self._extract_post_date(node)
        post_url = self._extract_post_url(node, page_url)

        return ForumPost(
            record_id="",
            thread_title=thread_title,
            author=author,
            published_at=published_at,
            content=content,
            post_url=post_url,
            page_url=page_url,
            forum_name=forum_name,
            forum_url=forum_url,
        )

    def _extract_post_date(self, node) -> datetime | None:
        for selector in _DATE_SELECTORS:
            date_node = node.css_first(selector)
            if date_node is None:
                continue
            value = date_node.attributes.get("datetime")
            if not value:
                value = date_node.text(deep=True).strip()
            if not value:
                continue
            try:
                return datetime.fromisoformat(value)
            except ValueError:
                continue
        return None

    def _extract_post_url(self, node, page_url: str) -> str:
        link = node.css_first('a[href*="#post"], a[href*="&p="], a[href*="?p="], a[href*="/post/"]')
        if link is None:
            link = node.css_first("a[href]")
        if link is None:
            return page_url
        href = (link.attributes.get("href") or "").strip()
        if not href or href.startswith("#"):
            return page_url
        return urljoin(page_url, href)

    def _extract_next_url(self, tree: HTMLParser, page_url: str) -> str | None:
        for selector in _NEXT_LINK_SELECTORS:
            node = tree.css_first(selector)
            if node is None:
                continue
            href = (node.attributes.get("href") or "").strip()
            if href:
                return urljoin(page_url, href)
        for node in tree.css("a"):
            text = node.text(deep=True).strip().lower()
            if text in ("next", "next page", "next »", "»"):
                href = (node.attributes.get("href") or "").strip()
                if href:
                    return urljoin(page_url, href)
        return None


__all__ = ["ForumParser"]