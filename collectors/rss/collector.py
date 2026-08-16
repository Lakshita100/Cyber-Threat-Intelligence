import json
import os

from .config import RSS_FEEDS
from .fetcher import RSSFetcher
from .parser import RSSParser


class RSSCollector:
    """Collect and normalize articles from configured RSS feeds."""

    def __init__(self):
        self.fetcher = RSSFetcher()
        self.parser = RSSParser()

    def collect(self):
        all_articles = []

        for feed_config in RSS_FEEDS:
            feed_url = feed_config.get("url")
            source_name = feed_config.get("name", "")
            feed = self.fetcher.fetch(feed_url)
            articles = self.parser.parse(feed, source_name)
            all_articles.extend(articles)

        return all_articles


if __name__ == "__main__":
    collector = RSSCollector()
    articles = collector.collect()

    print(f"Articles collected: {len(articles)}")

    for article in articles[:5]:
        print(f"- [{article['source']}] {article['title']}")

    # Export collected articles to a JSON file for sharing
    out_path = os.path.join(os.path.dirname(__file__), "articles.json")
    try:
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(articles, f, ensure_ascii=False, indent=2)
        print(f"Wrote {len(articles)} articles to {out_path}")
    except (OSError, TypeError) as exc:
        print(f"Failed to write articles to {out_path}: {exc}")