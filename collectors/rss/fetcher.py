import feedparser


class RSSFetcher:
    """Fetch RSS/Atom feeds."""

    def fetch(self, url: str):
        return feedparser.parse(url)