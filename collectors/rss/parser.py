class RSSParser:
    """Convert RSS entries into normalized article dictionaries."""

    def parse(self, feed, source_name):
        articles = []

        for entry in feed.entries:
            article = {
                "source": source_name,
                "title": entry.get("title", ""),
                "description": entry.get("description", ""),
                "url": entry.get("link", ""),
                "published_at": entry.get("published", ""),
            }

            articles.append(article)

        return articles