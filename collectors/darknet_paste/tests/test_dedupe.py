from collectors.darknet_paste.dedupe import Deduplicator, content_hash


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