from selectolax.parser import HTMLParser

# Elements that can execute content or load external resources and must be removed.
_DANGEROUS_TAGS = (
    "script",
    "iframe",
    "form",
    "object",
    "embed",
    "applet",
    "style",
    "link",
    "meta",
    "base",
    "img",
    "video",
    "audio",
    "source",
    "track",
    "canvas",
    "svg",
    "math",
)

# Attributes that can execute code or load unwanted resources.
_DANGEROUS_URL_ATTRIBUTES = ("href", "src", "action", "codebase", "data", "formaction")

_DANGEROUS_URL_SCHEMES = ("javascript:", "vbscript:", "data:", "file:")


class ClearwebSanitizer:
    """Converts untrusted clear-web HTML into safe normalized text.

    Removes executable content, forms, external resource elements, inline
    event handlers, and dangerous URL schemes before content is stored.
    Never executes or renders the page content.
    """

    def sanitize(self, html: str) -> str:
        """Return the safe plain-text content extracted from ``html``."""
        tree = HTMLParser(html)
        for node in list(tree.css(",".join(_DANGEROUS_TAGS))):
            node.decompose()

        for node in tree.css("*"):
            for attr_name in _DANGEROUS_URL_ATTRIBUTES:
                value = node.attributes.get(attr_name, "")
                if self._has_dangerous_scheme(value):
                    node.decompose()
                    break

            for attr_name in list(node.attributes.keys()):
                if attr_name.startswith("on"):
                    try:
                        del node.attributes[attr_name]
                    except (KeyError, AttributeError):
                        pass

        body = tree.body
        if body is None:
            return ""
        return body.text(deep=True, separator="\n").strip()

    @staticmethod
    def _has_dangerous_scheme(value: str | None) -> bool:
        if not value:
            return False
        lowered = value.strip().lower()
        return any(lowered.startswith(scheme) for scheme in _DANGEROUS_URL_SCHEMES)


__all__ = ["ClearwebSanitizer"]
