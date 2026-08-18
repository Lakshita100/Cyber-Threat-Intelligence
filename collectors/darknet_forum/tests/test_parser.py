from datetime import UTC, datetime
from pathlib import Path

from collectors.darknet_forum.models import ForumPage, ForumPost
from collectors.darknet_forum.parser import ForumParser

FIXTURE_DIR = Path(__file__).parent / "fixtures"

_parser = ForumParser()

PAGE_URL = "http://forum.onion/threads/selling-account-dumps"


def _page_html(name="forum_page.html") -> str:
    return (FIXTURE_DIR / name).read_text(encoding="utf-8")


def test_parse_extracts_thread_title_and_page():
    page = _parser.parse(
        _page_html(), PAGE_URL, forum_name="testforum", forum_url="http://forum.onion/"
    )
    assert isinstance(page, ForumPage)
    assert "Selling account dumps" in page.thread_title
    assert page.page_url == PAGE_URL


def test_parse_extracts_multiple_posts():
    page = _parser.parse(_page_html(), PAGE_URL)
    assert len(page.posts) == 3
    assert all(isinstance(post, ForumPost) for post in page.posts)


def test_parse_extracts_author_and_date_per_post():
    page = _parser.parse(_page_html(), PAGE_URL)
    first = page.posts[0]
    assert first.author == "darkseller"
    assert first.published_at == datetime(2026, 7, 1, 9, 15, 0, tzinfo=UTC)
    assert first.thread_title == page.thread_title


def test_parse_extracts_post_urls():
    page = _parser.parse(_page_html(), PAGE_URL)
    urls = [post.post_url for post in page.posts]
    assert urls == [
        "http://forum.onion/threads/selling-account-dumps/#post-112",
        "http://forum.onion/threads/selling-account-dumps/#post-113",
        "http://forum.onion/threads/selling-account-dumps/#post-114",
    ]


def test_parse_keeps_post_content():
    page = _parser.parse(_page_html(), PAGE_URL)
    assert "192.168.1.100" in page.posts[0].content
    assert "evil.example.com" in page.posts[1].content
    assert "5d41402abc4b2a76b9719d911017c592" in page.posts[2].content


def test_parse_detects_next_pagination_link():
    page = _parser.parse(_page_html(), PAGE_URL)
    assert page.next_url == "http://forum.onion/threads/selling-account-dumps?page=2"


def test_parse_empty_html_yields_no_posts():
    page = _parser.parse("<html><body></body></html>", PAGE_URL)
    assert page.posts == []
    assert page.next_url is None


def test_parse_malformed_html_does_not_raise():
    page = _parser.parse("<div class='forum-post'><span>unclosed", PAGE_URL)
    assert isinstance(page, ForumPage)


def test_parse_ignores_duplicate_post_blocks():
    duplicated = (
        "<html><body><div class=\"thread\">"
        "<article class=\"forum-post\"><span class=\"username\">a</span>"
        "<div class=\"post-content\">duplicate post content here 1.2.3.4</div></article>"
        "<article class=\"forum-post\"><span class=\"username\">a</span>"
        "<div class=\"post-content\">duplicate post content here 1.2.3.4</div></article>"
        "<article class=\"forum-post\"><span class=\"username\">b</span>"
        "<div class=\"post-content\">a different post body here 5.6.7.8</div></article>"
        "</div></body></html>"
    )
    page = _parser.parse(duplicated, PAGE_URL)
    assert len(page.posts) == 2