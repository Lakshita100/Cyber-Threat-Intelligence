"""Fixture RSS feed with a single article (used for dedup tests)."""

SINGLE_ITEM_FEED = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>Security Research Blog</title>
    <link>https://blog.example.com/</link>
    <description>Security research</description>
    <item>
      <title>Single Article</title>
      <link>https://blog.example.com/2024/single</link>
      <pubDate>Tue, 01 Aug 2026 10:00:00 +0000</pubDate>
      <description>
        &lt;p&gt;Compromised host at 203.0.113.7 and evil.example.org.&lt;/p&gt;
      </description>
    </item>
  </channel>
</rss>
"""


def write_fixture(path) -> None:
    """Write the fixture to disk (used to seed fetcher fixtures)."""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(SINGLE_ITEM_FEED)


__all__ = ["SINGLE_ITEM_FEED", "write_fixture"]