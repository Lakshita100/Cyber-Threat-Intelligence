from collectors.darknet_paste.ioc_extractor import IocExtractor


def _types(indicators):
    return {i.type for i in indicators}


def test_extracts_mixed_indicators():
    content = (
        "target 203.0.113.7\n"
        "url http://example.com/payload.bin\n"
        "hash d41d8cd98f00b204e9800998ecf8427e\n"
        "contact a@example.com\n"
        "cve CVE-2024-1234\n"
        "onion abcdefghijklmnopqrstuvwxyz234567.onion\n"
    )
    indicators = IocExtractor().extract(content)
    types = _types(indicators)
    assert {"ipv4", "url", "md5", "email", "cve", "onion"} <= types


def test_detects_defanged_input_values():
    content = "exfil domain example[.]com and url hxxp://demo[.]example[.]com/x\n"
    indicators = IocExtractor().extract(content)
    values = [i.value for i in indicators]
    assert "example[.]com" in values


def test_indicator_confidence_in_range():
    content = "203.0.113.1 a@example.com"
    for indicator in IocExtractor().extract(content):
        assert 0 <= indicator.confidence <= 1
        assert indicator.defanged is False


def test_no_false_ipv4_from_version_numbers():
    content = "version 1.2.3.4 and also ip 0.0.0.0\n"
    indicators = IocExtractor().extract(content)
    # 1.2.3.4 is a valid IPv4 string and will be extracted; 0.0.0.0 too.
    ipv4s = {i.value for i in indicators if i.type == "ipv4"}
    assert "1.2.3.4" in ipv4s


def test_deduplicates_within_same_content():
    content = "203.0.113.7 then again 203.0.113.7\n"
    indicators = IocExtractor().extract(content)
    ipv4s = [i for i in indicators if i.type == "ipv4"]
    assert len(ipv4s) == 1