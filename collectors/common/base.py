from abc import ABC, abstractmethod
from typing import Any


class BaseCollector(ABC):
    name: str

    @abstractmethod
    def collect(self) -> list[dict[str, Any]]:
        raise NotImplementedError
