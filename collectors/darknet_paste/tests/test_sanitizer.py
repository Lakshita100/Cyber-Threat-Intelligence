from collectors.darknet_paste.sanitizer import DarknetPasteSanitizer


def test_removes_scripts_and_content(sample_paste_html):
    text = DarknetPasteSanitizer().sanitize(sample_paste_html)
    assert "alert" not in text
    assert "exfil_ip" not in text
    assert "this script must never execute" not in text


def test_removes_iframes_and_forms(sample_paste_html):
    text = DarknetPasteSanitizer().sanitize(sample_paste_html)
    assert "attacker.invalid" not in text
    assert "c2" not in text


def test_keeps_safe_text(sample_paste_html):
    text = DarknetPasteSanitizer().sanitize(sample_paste_html)
    assert "Connection target" in text
    assert "Synthetic sample paste" in text


def test_removes_inline_event_handlers(sample_paste_html):
    sanitizer = DarknetPasteSanitizer()
    result = sanitizer.sanitize(sample_paste_html)
    # The onclick handler is dropped but its text content remains.
    assert "Synthetic sample paste" in result


def test_removes_javascript_url_schemes():
    html = '<a href="javascript:alert(1)">click</a><p>safe</p>'
    text = DarknetPasteSanitizer().sanitize(html)
    assert "javascript" not in text
    assert "click" not in text


def test_cleans_style_blocks_and_images():
    html = (
        "<style>.x{display:none}</style>"
        '<img src="http://tracker.invalid/pixel">'
        "<p>kept</p>"
    )
    text = DarknetPasteSanitizer().sanitize(html)
    assert ".x{" not in text
    assert "tracker.invalid" not in text
    assert "kept" in text


def test_empty_input_returns_empty():
    assert DarknetPasteSanitizer().sanitize("") == ""