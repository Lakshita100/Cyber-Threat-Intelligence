"""Heuristic source type classification (paste vs forum vs ...).

The classifier is a lightweight lexical classifier tuned to prioritize
paste sources. It never executes or fetches content; it inspects the
sanitized body text.
"""

import re

from .models.registry import SourceType


class SourceClassifier:
    """Classifies a document body into a coarse source type."""

    _PASTE_HINTS = re.compile(
        r"\b(paste|pastebin|0x0|dump|pasted?)\b", re.IGNORECASE
    )
    _FORUM_HINTS = re.compile(
        r"\b(forum|board|thread|posting|register|member since)\b", re.IGNORECASE
    )
    _MARKET_HINTS = re.compile(
        r"\b(shop|market|escrow|listing|price|buy now|product)\b", re.IGNORECASE
    )
    _CHAT_HINTS = re.compile(
        r"\b(chat|log|irc|channel|nick)\b", re.IGNORECASE
    )

    def classify(
        self,
        title: str = "",
        body: str = "",
        url_hint: str = "",
    ) -> SourceType:
        text = " ".join(part for part in (title, body, url_hint) if part)
        if len(text.strip()) < 20:
            return SourceType.UNKNOWN

        paste = len(self._PASTE_HINTS.findall(text))
        forum = len(self._FORUM_HINTS.findall(text))
        market = len(self._MARKET_HINTS.findall(text))
        chat = len(self._CHAT_HINTS.findall(text))

        # pastes are prioritized per requirements
        scoring = {
            SourceType.PASTE: paste * 2,
            SourceType.FORUM: forum,
            SourceType.MARKETPLACE: market,
            SourceType.CHAT: chat,
        }
        best = max(scoring, key=scoring.__getitem__)
        if scoring[best] == 0:
            return SourceType.UNKNOWN
        return best


__all__ = ["SourceClassifier"]