from ..errors import InvalidConfigurationError
from .base import BaseParser
from .generic import GenericPasteParser


class ParserRegistry:
    """Resolves the correct parser for a configured ``parser_type``.

    Parser selection is configuration-driven via ``source.parser_type``.
    Custom parsers can be registered by name; unknown types fall back to the
    generic paste parser.
    """

    def __init__(self) -> None:
        self._parsers: dict[str, BaseParser] = {}
        self.register(GenericPasteParser())

    def register(self, parser: BaseParser) -> None:
        self._parsers[parser.parser_type] = parser

    def get(self, parser_type: str) -> BaseParser:
        if parser_type in self._parsers:
            return self._parsers[parser_type]
        if parser_type and parser_type not in ("generic_paste",):
            raise InvalidConfigurationError(f"unknown parser_type: {parser_type!r}")
        return self._parsers["generic_paste"]

    def resolve(self, parser_type: str) -> BaseParser:
        return self.get(parser_type)

    @property
    def available(self) -> list[str]:
        return sorted(self._parsers)


__all__ = ["ParserRegistry"]