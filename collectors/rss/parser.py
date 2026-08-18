"""Convert normalized feedparser output into platform ArticleRecords."""

from datetime import UTC, datetime

from collectors.darknet_paste.dedupe import content_hash

from .models import ArticleRecord


class RssParser:
    """Extract articles from a parsed feed (RSS 2.0 / Atom)."""

    def parse(self, feed, source_name: str, feed_url: str) -> list[ArticleRecord]:
        """Return one :class:`ArticleRecord` per entry in ``feed``."""
        records: list[ArticleRecord] = []
        entries = getattr(feed, "entries", None) or []
        for entry in entries:
            link = str(entry.get("link") or "").strip()
            if not link:
                continue
            title = str(entry.get("title") or "").strip()
            description = self._entry_description(entry)
            published_at = self._entry_datetime(entry)
            author = self._entry_author(entry)

            records.append(
                ArticleRecord(
                    record_id=f"rss-{content_hash(f'{feed_url}|{link}')[:16]}",
                    title=title,
                    description=description,
                    source_url=link,
                    feed_url=feed_url,
                    source_name=source_name,
                    author=author,
                    published_at=published_at,
                )
            )
        return records

    @staticmethod
    def _entry_description(entry) -> str:
        for key in ("summary", "description", "content"):
            value = entry.get(key)
            if not value:
                continue
            if isinstance(value, list):
                parts = [str(item.get("value") or "") for item in value]
                return " ".join(p for p in parts if p).strip()
            return str(value).strip()
        return ""

    @staticmethod
    def _entry_author(entry) -> str:
        authors = entry.get("authors") or []
        if authors:
            first = authors[0]
            name = str(first.get("name") or "").strip()
            if name:
                return name
            email = str(first.get("email") or "").strip()
            if email:
                return email
        return str(entry.get("author") or "").strip()

    @staticmethod
    def _entry_datetime(entry) -> datetime | None:
        parsed = entry.get("published_parsed") or entry.get("updated_parsed")
        if not parsed:
            return None
        return RssParser.struct_to_utc(parsed)

    @staticmethod
    def struct_to_utc(struct) -> datetime:
        """Convert a ``time.struct_time`` to an aware UTC datetime."""
        return datetime(
            struct.tm_year,
            struct.tm_mon,
            struct.tm_mday,
            struct.tm_hour,
            struct.tm_min,
            struct.tm_sec,
            tzinfo=UTC,
        )


__all__ = ["RssParser"]