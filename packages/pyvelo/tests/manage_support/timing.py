import time
from collections.abc import Callable


def fastest[T](run: Callable[[], T], runs: int = 5) -> tuple[T, float]:
    best = float("inf")
    result = run()
    for _ in range(runs):
        began = time.perf_counter()
        result = run()
        best = min(best, time.perf_counter() - began)
    return result, best
