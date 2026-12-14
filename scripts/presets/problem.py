from dataclasses import dataclass
from typing import Self

from .names import LookupName


@dataclass(frozen=True)
class Problem:
    """Where a preset disagrees with its service's spec, about one of its
    operations or lookups."""

    subject: str
    message: str

    @classmethod
    def of_lookup(cls, name: LookupName, message: str) -> Self:
        return cls(f"lookup {name}", message)

    def __str__(self) -> str:
        return f"{self.subject}: {self.message}"
