"""Parser abstraction and registry."""

from .base import BaseParser
from .generic import GenericPasteParser
from .registry import ParserRegistry

__all__ = ["BaseParser", "GenericPasteParser", "ParserRegistry"]