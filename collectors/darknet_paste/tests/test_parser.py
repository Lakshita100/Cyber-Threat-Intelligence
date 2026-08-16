from collectors.darknet_paste.parser import DarknetPasteParser


def test_parse_extracts_metadata(sample_paste_html):
    paste = DarknetPasteParser().parse(sample_paste_html, "http://sitename.onion/paste/1")
    assert paste.title == "Synthetic sample paste"
    assert paste.author == "synthetic-fixture"
    assert paste.source_url == "http://sitename.onion/paste/1"
    assert "Synthetic sample paste" in paste.content
    assert paste.raw_content == sample_paste_html


def test_parse_is_non_executing(sample_paste_html):
    # Parsing must never execute script content; it just reads it as data.
    paste = DarknetPasteParser().parse(sample_paste_html, "http://sitename.onion/paste/1")
    assert "alert" in paste.content or "exfil" in paste.content


def test_parse_empty_input():
    paste = DarknetPasteParser().parse("", "http://sitename.onion/paste/empty")
    assert paste.content == ""
    assert paste.title == ""


def test_parse_missing_title():
    html = "<html><body><p>just body text</p></body></html>"
    paste = DarknetPasteParser().parse(html, "http://sitename.onion/paste/x")
    assert paste.title == ""
    assert "just body text" in paste.content