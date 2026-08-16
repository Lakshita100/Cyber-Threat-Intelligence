import re

from app.models.events import Indicator

_IPV4_RE = re.compile(
    r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"
)

_IPV6_RE = re.compile(
    r"(?<![\w:])"
    r"(?:[0-9a-fA-F]{1,4}:){2,7}(?:[0-9a-fA-F]{1,4}|:)"
    r"(?![\w:])"
)

_DOMAIN_RE = re.compile(
    r"(?<![\w.@-])"
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,63}"
    r"(?![\w-])",
    re.IGNORECASE,
)

_ONION_RE = re.compile(
    r"(?<![\w.])"
    r"[a-z2-7]{16,56}\.onion"
    r"(?![\w-])",
    re.IGNORECASE,
)

_URL_RE = re.compile(
    r"(?<![\w])"
    r"(?:https?|ftp)://"
    r"(?:[^\s<>\"'\[\]]+\.)?"
    r"[^\s<>\"'\[\]]+"
)

_MD5_RE = re.compile(r"(?<![0-9a-fA-F])(?=[0-9a-fA-F]{32}\b)[0-9a-fA-F]{32}(?![0-9a-fA-F])")
_SHA1_RE = re.compile(r"(?<![0-9a-fA-F])(?=[0-9a-fA-F]{40}\b)[0-9a-fA-F]{40}(?![0-9a-fA-F])")
_SHA256_RE = re.compile(r"(?<![0-9a-fA-F])(?=[0-9a-fA-F]{64}\b)[0-9a-fA-F]{64}(?![0-9a-fA-F])")

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

_EMAIL_RE = re.compile(
    r"(?<![\w.])"
    r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63}"
    r"(?![\w.])"
)

_DEFANGED_DOMAIN_RE = re.compile(
    r"(?<![\w.\]])"
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\[\.\])+"
    r"[a-zA-Z]{2,63}"
    r"(?![\w-])",
    re.IGNORECASE,
)

_DEFANGED_IPV4_RE = re.compile(
    r"(?<![\d.])\d{1,3}(?:\[\.\]\d{1,3}){3}(?![\d.])",
)

_DEFANGED_EMAIL_RE = re.compile(
    r"(?<![\w.])"
    r"[a-zA-Z0-9._%+-]+\[@\][a-zA-Z0-9.-]*\[\.\][a-zA-Z]{2,63}"
    r"(?![\w.])",
)

_DEFANGED_URL_RE = re.compile(
    r"(?<![\w])"
    r"(?:hxxp|hxxps|ftp)://"
    r"[^\s<>\"'\[\]]+",
)

_CONFIDENCE = {
    "ipv4": 0.95,
    "ipv6": 0.95,
    "domain": 0.9,
    "url": 0.9,
    "md5": 0.95,
    "sha1": 0.95,
    "sha256": 0.95,
    "cve": 0.98,
    "onion": 0.9,
    "email": 0.85,
}


class IocExtractor:
    """Extracts candidate indicators from collected content.

    Extraction records that a value appeared in the content; it is not a
    verdict that the value is malicious. Confidence reflects extraction
    confidence, not threat severity.
    """

    def extract(self, content: str) -> list[Indicator]:
        indicators: list[Indicator] = []
        seen: set[tuple[str, str]] = set()

        for type_, value, defanged in self._scan(content):
            key = (type_, value)
            if key in seen:
                continue
            seen.add(key)
            indicators.append(
                Indicator(
                    type=type_,
                    value=value,
                    confidence=_CONFIDENCE.get(type_, 0.9),
                    defanged=defanged,
                )
            )
        return indicators

    def _scan(self, content: str) -> list[tuple[str, str, bool]]:
        matches: list[tuple[str, str, bool]] = []

        for raw in _CVE_RE.findall(content):
            matches.append(("cve", raw.upper(), False))

        for raw in _DEFANGED_EMAIL_RE.findall(content):
            matches.append(("email", raw, True))
        for raw in _EMAIL_RE.findall(content):
            matches.append(("email", raw, False))

        for raw in _MD5_RE.findall(content):
            matches.append(("md5", raw.lower(), False))
        for raw in _SHA1_RE.findall(content):
            matches.append(("sha1", raw.lower(), False))
        for raw in _SHA256_RE.findall(content):
            matches.append(("sha256", raw.lower(), False))

        for raw in _ONION_RE.findall(content):
            matches.append(("onion", raw.lower(), False))

        for raw in _DEFANGED_IPV4_RE.findall(content):
            matches.append(("ipv4", raw, True))
        for raw in _IPV4_RE.findall(content):
            if self._is_valid_ipv4(raw):
                matches.append(("ipv4", raw, False))

        for raw in _IPV6_RE.findall(content):
            matches.append(("ipv6", raw.lower(), False))

        for raw in _DEFANGED_DOMAIN_RE.findall(content):
            lower = raw.lower()
            if lower.endswith("[.]onion"):
                continue
            matches.append(("domain", lower, True))
        for raw in _DOMAIN_RE.findall(content):
            lower = raw.lower()
            if lower.endswith(".onion"):
                continue
            matches.append(("domain", lower, False))

        for raw in _DEFANGED_URL_RE.findall(content):
            matches.append(("url", raw, True))
        for raw in _URL_RE.findall(content):
            matches.append(("url", raw, False))

        return matches

    @staticmethod
    def _is_valid_ipv4(raw: str) -> bool:
        parts = raw.split(".")
        if len(parts) != 4:
            return False
        return all(0 <= int(p) <= 255 for p in parts if p.isdigit())


__all__ = ["IocExtractor"]