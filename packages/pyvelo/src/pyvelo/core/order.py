"""Which items of a reordered list need not move."""

from bisect import bisect_left
from collections.abc import Sequence


def staying(order: Sequence[int]) -> set[int]:
    """The positions in *order* of a longest increasing run.

    They are the items that need not move.
    """
    # tails[k]: the position in order of the last value of the run of length k + 1
    tails: list[int] = []
    values: list[int] = []  # order[tails[k]]
    before: list[
        int
    ] = []  # before[n]: the position of the value before order[n] in its run, or -1
    for n, value in enumerate(order):
        k = bisect_left(values, value)
        before.append(tails[k - 1] if k else -1)
        if k == len(tails):
            tails.append(n)
            values.append(value)
        else:
            tails[k] = n
            values[k] = value
    kept: set[int] = set()
    n = tails[-1] if tails else -1
    while n >= 0:
        kept.add(n)
        n = before[n]
    return kept
