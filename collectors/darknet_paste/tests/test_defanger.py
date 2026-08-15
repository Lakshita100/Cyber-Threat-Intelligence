from app.models.events import Indicator

from collectors.darknet_paste.defanger import Defender


def _indicator(type_: str, value: str) -> Indicator:
    return Indicator(type=type_, value=value, confidence=0.9, defanged=False)


def test_defang_domain():
    result = Defender().defang_many([_indicator("domain", "example.com")])
    assert result[0].value == "example[.]com"
    assert result[0].defanged is True


def test_defang_ipv4():
    result = Defender().defang_many([_indicator("ipv4", "203.0.113.7")])
    assert result[0].value == "203[.]0[.]113[.]7"


def test_defang_email():
    result = Defender().defang_many([_indicator("email", "a@example.com")])
    assert result[0].value == "a[@]example[.]com"


def test_defang_url():
    result = Defender().defang_many([_indicator("url", "http://example.com/path")])
    assert result[0].value == "hxxp://example[.]com/path"


def test_defang_onion():
    result = Defender().defang_many([_indicator("onion", "abcdef.onion")])
    assert result[0].value == "abcdef[.]onion"


def test_hash_values_unchanged():
    value = "d41d8cd98f00b204e9800998ecf8427e"
    result = Defender().defang_many([_indicator("md5", value)])
    assert result[0].value == value
    assert result[0].defanged is True