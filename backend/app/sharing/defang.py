"""Defang -> machine-readable value conversion for STIX patterns.

Indicators are stored defanged (e.g. ``45[.]84[.]107[.]174``) so they are
safe to display. STIX patterns require the machine-readable form (e.g.
``45.84.107.174``), so sharing must reverse the platform's defang
representation before building patterns. The reverse mappings below mirror
:class:`collectors.darknet_paste.defanger.Defender` exactly.
"""

from __future__ import annotations


class DefangError(ValueError):
    """Raised when a defanged value cannot be safely converted."""


def machine_readable(value: str, type_: str) -> str:
    """Return the machine-readable form of a possibly-defanged value."""
    if type_ in ("domain", "onion"):
        return value.replace("[.]", ".")
    if type_ == "ipv4":
        return value.replace("[.]", ".")
    if type_ == "ipv6":
        return value.replace("[:]", ":")
    if type_ == "email":
        return value.replace("[@]", "@").replace("[.]", ".")
    if type_ == "url":
        return (
            value.replace("hxxps://", "https://")
            .replace("hxxp://", "http://")
            .replace("[.]", ".")
        )
    return value


def assert_machine_readable(value: str, type_: str) -> str:
    """Return the machine-readable form and reject residual defang markers."""
    converted = machine_readable(value, type_)
    if "[.]" in converted or "[@]" in converted or "[:]" in converted:
        raise DefangError(
            f"value for {type_!r} still contains defang markers: {value!r}"
        )
    if type_ == "url" and converted.startswith("hxx"):
        raise DefangError(f"url {value!r} still uses hxxp scheme")
    return converted


__all__ = ["DefangError", "assert_machine_readable", "machine_readable"]