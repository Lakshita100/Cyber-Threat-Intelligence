from app.models.events import Indicator


class Defender:
    """Defangs indicator values for safe representation.

    Defanging is a representation mechanism only; it is not a threat verdict.
    """

    def defang(self, indicator: Indicator) -> Indicator:
        value = self._defang_value(indicator.value, indicator.type)
        return indicator.model_copy(update={"value": value, "defanged": True})

    def defang_many(self, indicators: list[Indicator]) -> list[Indicator]:
        return [self.defang(indicator) for indicator in indicators]

    def _defang_value(self, value: str, type_: str) -> str:
        if type_ in ("domain", "onion"):
            return value.replace(".", "[.]")
        if type_ == "ipv4":
            return value.replace(".", "[.]")
        if type_ == "email":
            return value.replace("@", "[@]").replace(".", "[.]")
        if type_ == "url":
            value = value.replace("http://", "hxxp://").replace("https://", "hxxps://")
            return value.replace(".", "[.]")
        if type_ == "ipv6":
            return value.replace(":", "[:]")
        return value


__all__ = ["Defender"]