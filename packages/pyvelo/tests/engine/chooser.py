from collections.abc import Sequence
from typing import Protocol


class Chooser(Protocol):
    def choice[T](self, seq: Sequence[T], /) -> T: ...

    def randrange(self, start: int, stop: int | None = None, /) -> int: ...

    def random(self) -> float: ...


def pick[T](rng: Chooser, seq: Sequence[T]) -> T:
    return seq[0] if len(seq) == 1 else rng.choice(seq)


def chance(rng: Chooser, p: float) -> bool:
    return rng.randrange(100) >= round(100 * (1 - p))
