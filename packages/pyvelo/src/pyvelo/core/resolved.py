"""A value of the effective view with where it comes from."""

from dataclasses import dataclass
from enum import StrEnum

__all__ = ["Origin", "Resolved"]


class Origin(StrEnum):
    """Where an effective value comes from."""

    EDGE = "edge"
    PROFILE = "profile"
    FACTORY = "factory"


@dataclass(frozen=True)
class Resolved[T]:
    """An effective value with its *origin* and its *source*.

    The source is the wire path in the layer it came from.
    """

    origin: Origin
    value: T
    source: str

    def __bool__(self) -> bool:
        """Raise ``TypeError``: a ``Resolved`` is not a condition.

        The message says to test ``.value`` or read ``.origin`` instead.
        """
        raise TypeError(
            f"a Resolved ({self.source}) is not a condition: it holds the value "
            "with its origin and source, and a test of it would be true "
            "whatever the value is. Test .value (the value the edge runs "
            "with), or read .origin to see where it comes from"
        )
