"""Tests for defang -> machine-readable conversion used by STIX mapping."""

import pytest

from app.sharing.defang import DefangError, assert_machine_readable, machine_readable


def test_machine_readable_ipv4():
    assert machine_readable("185[.]130[.]5[.]66", "ipv4") == "185.130.5.66"


def test_machine_readable_domain():
    assert machine_readable("c2[.]example[.]com", "domain") == "c2.example.com"


def test_machine_readable_url_http():
    assert machine_readable("hxxp://bad[.]example[.]com", "url") == "http://bad.example.com"


def test_machine_readable_url_https():
    assert (
        machine_readable("hxxps://bad[.]example[.]com/x", "url")
        == "https://bad.example.com/x"
    )


def test_machine_readable_email():
    assert machine_readable("joe[@]example[.]com", "email") == "joe@example.com"


def test_machine_readable_plain_value_passthrough():
    assert machine_readable("1.2.3.4", "ipv4") == "1.2.3.4"


def test_machine_readable_hash_passthrough():
    h = "a" * 64
    assert machine_readable(h, "sha256") == h


def test_machine_readable_onion():
    assert machine_readable("deadbeef[.]onion", "onion") == "deadbeef.onion"


def test_machine_readable_unrecognized_type_returns_unchanged():
    assert machine_readable("whatever", "unknown_type") == "whatever"


@pytest.mark.parametrize(
    "value,indicator_type",
    [
        ("185[.]130[.]5[.]66", "ipv4"),
        ("c2[.]example[.]com", "domain"),
        ("hxxps://bad[.]example[.]com", "url"),
        ("hxxp://bad[.]example[.]com", "url"),
        ("joe[@]example[.]com", "email"),
        ("deadbeef[.]onion", "onion"),
    ],
)
def test_assert_machine_readable_accepts_known_defangs(value, indicator_type):
    assert_machine_readable(value, indicator_type)


def test_assert_machine_readable_rejects_residual_markers():
    with pytest.raises(DefangError):
        assert_machine_readable("bad[@]example[.]com", "ipv4")
    with pytest.raises(DefangError):
        assert_machine_readable("hxxp[://]bad[.]example[.]com", "url")


def test_assert_machine_readable_accepts_plain_ipv4():
    assert assert_machine_readable("185.130.5.66", "ipv4") == "185.130.5.66"