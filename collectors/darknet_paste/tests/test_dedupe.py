from unittest.mock import MagicMock

import pytest
import redis

from collectors.darknet_paste.config import DarknetPasteSettings
from collectors.darknet_paste.dedupe import (
    Deduplicator,
    RedisDeduplicator,
    content_hash,
)
from collectors.darknet_paste.errors import DedupeError


def test_content_hash_is_stable():
    assert content_hash("same content") == content_hash("same content")
    assert content_hash("same content") != content_hash("different content")


def test_duplicate_detection():
    dedupe = Deduplicator()
    assert dedupe.is_duplicate("hello") is False
    dedupe.mark("hello")
    assert dedupe.is_duplicate("hello") is True
    assert dedupe.is_duplicate("hello world") is False


def test_mark_hash_by_digest():
    dedupe = Deduplicator()
    dedupe.mark_hash(content_hash("abc"))
    assert dedupe.is_duplicate("abc") is True


def test_redis_dedup_is_duplicate_queries_member():
    client = MagicMock()
    client.sismember.return_value = 1
    dedupe = RedisDeduplicator(DarknetPasteSettings(), client=client)
    assert dedupe.is_duplicate("hello") is True
    client.sismember.assert_called_once_with("cti:dedup:paste_hashes", content_hash("hello"))


def test_redis_dedup_mark_adds_member():
    client = MagicMock()
    dedupe = RedisDeduplicator(DarknetPasteSettings(), client=client)
    dedupe.mark("hello")
    client.sadd.assert_called_once_with("cti:dedup:paste_hashes", content_hash("hello"))


def test_redis_dedup_persists_across_instances():
    shared_client = MagicMock()
    shared_client.sismember.side_effect = [0, 1]
    first = RedisDeduplicator(DarknetPasteSettings(), client=shared_client)
    second = RedisDeduplicator(DarknetPasteSettings(), client=shared_client)
    assert first.is_duplicate("hello") is False
    first.mark("hello")
    assert second.is_duplicate("hello") is True


def test_redis_dedup_fails_closed_on_redis_error():
    client = MagicMock()
    client.sismember.side_effect = redis.RedisError("redis down")
    dedupe = RedisDeduplicator(DarknetPasteSettings(), client=client)
    with pytest.raises(DedupeError):
        dedupe.is_duplicate("hello")