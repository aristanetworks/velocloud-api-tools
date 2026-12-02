from collections.abc import Sequence
from typing import Protocol


class Chooser(Protocol):
    def choice[T](self, seq: Sequence[T], /) -> T: ...

    def randrange(self, start: int, stop: int | None = None, /) -> int: ...

    def random(self) -> float: ...


def chance(rng: Chooser, p: float) -> bool:
    return rng.randrange(100) >= round(100 * (1 - p))
