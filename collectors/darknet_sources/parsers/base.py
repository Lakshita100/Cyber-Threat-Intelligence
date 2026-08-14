from abc import ABC, abstractmethod

from ..models.document import ParsedDocument


class BaseParser(ABC):
    """Contract for a parser that turns a sanitized document into structure.

    Implementations must never execute retrieved content; they only read it
    as data.
    """

    parser_type: str

    @abstractmethod
    def parse(self, html: str, source_url: str) -> ParsedDocument:
        raise NotImplementedError