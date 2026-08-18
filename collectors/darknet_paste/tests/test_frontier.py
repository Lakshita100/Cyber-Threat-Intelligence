from collectors.darknet_paste.frontier import Frontier


def test_empty_frontier_returns_none():
    frontier = Frontier()
    assert frontier.next() is None
    assert frontier.pending_count == 0


def test_add_and_iterate_in_order():
    frontier = Frontier()
    frontier.add("http://a.onion/1")
    frontier.add("http://a.onion/2")
    assert frontier.pending_count == 2
    assert frontier.next() == "http://a.onion/1"
    assert frontier.next() == "http://a.onion/2"
    assert frontier.next() is None


def test_duplicate_urls_not_reenqueued():
    frontier = Frontier()
    assert frontier.add("http://a.onion/1") is True
    assert frontier.add("http://a.onion/1") is False
    assert frontier.add("http://a.onion/1") is False
    assert frontier.pending_count == 1


def test_seeds_preloaded():
    frontier = Frontier(seeds=["http://a.onion/x", "http://a.onion/y"])
    assert frontier.pending_count == 2
    assert frontier.next() == "http://a.onion/x"


def test_add_many_counts_new_only():
    frontier = Frontier()
    frontier.add("http://a.onion/1")
    added = frontier.add_many(["http://a.onion/1", "http://a.onion/2"])
    assert added == 1
    assert frontier.pending_count == 2