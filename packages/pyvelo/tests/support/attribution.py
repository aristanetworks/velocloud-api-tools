from collections.abc import Callable, Hashable, Iterable, Sequence

from pyvelo.engine.facts import Facts
from pyvelo.engine.jobs import Pointer, added, fold
from pyvelo.engine.paths import Path
from pyvelo.engine.requires import Fact, Jobs, marks

type Dropped = tuple[str, str, Fact, Path]


def _missing[T: Hashable](
    module: str,
    kind: str,
    found: Sequence[tuple[Fact, Path]],
    kept: Callable[[Fact, Path], T],
    held: Iterable[T],
) -> list[Dropped]:
    have = set(held)
    return [(module, kind, f, p) for f, p in found if kept(f, p) not in have]


def dropped(made: Jobs, facts: Facts) -> list[Dropped]:
    if made.unbound or made.unplaced:
        return []
    found: list[Dropped] = []
    for module, at in made.ends.items():
        before = marks(module, at.start, made.config, facts, made.layer)
        after = marks(module, at.end, made.config, facts, made.layer)
        jobs = [each.job for each in made.jobs if each.job.target == module]

        def fact(f: Fact, _: Path) -> Fact:
            return f

        def pointer(f: Fact, p: Path, module: str = module) -> tuple[Fact, Pointer]:
            return f, Pointer(module, fold(p), p)

        checks: list[
            tuple[
                str,
                list[tuple[Fact, Path]],
                Callable[[Fact, Path], object],
                set[object],
            ]
        ] = [
            (
                "needs_before",
                added(after.needs_before, before.needs_before),
                fact,
                {f for j in jobs for f in j.needs_before},
            ),
            (
                "needs_at_write",
                added(after.needs_at_write, before.needs_at_write),
                fact,
                {f for j in jobs for f in j.needs_at_write},
            ),
            (
                "starts_pointing",
                added(after.points_at, before.points_at),
                pointer,
                {p for j in jobs for p in j.starts_pointing},
            ),
            (
                "stops_pointing",
                added(before.points_at, after.points_at),
                pointer,
                {p for j in jobs for p in j.stops_pointing},
            ),
            (
                "creates",
                added(after.creates, before.creates, by_place=False),
                fact,
                {f for j in jobs for f in j.creates},
            ),
            (
                "deletes",
                added(before.creates, after.creates, by_place=False),
                fact,
                {f for j in jobs for f in j.deletes},
            ),
        ]
        for kind, differences, kept, held in checks:
            found.extend(_missing(module, kind, differences, kept, held))
    return found
