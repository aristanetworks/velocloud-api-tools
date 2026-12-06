"""Rounds of jobs ordered by the facts each needs, creates and deletes."""

from collections.abc import Callable, Hashable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class Job[F: Hashable, P: Hashable]:
    target: str
    needs_before: tuple[F, ...] = ()
    needs_at_write: tuple[F, ...] = ()
    creates: frozenset[F] = frozenset()
    deletes: tuple[F, ...] = ()
    stops_pointing: frozenset[tuple[F, P]] = frozenset()
    starts_pointing: tuple[tuple[F, P], ...] = ()
    after: frozenset[int] = frozenset()

    def __post_init__(self) -> None:
        for name in ("needs_before", "needs_at_write", "deletes", "starts_pointing"):
            values: tuple[Hashable, ...] = getattr(self, name)
            if len(set(values)) != len(values):
                raise ValueError(f"{name} repeats a value: {values!r}")


@dataclass(frozen=True, slots=True)
class Start[F: Hashable, P: Hashable]:
    exists: Callable[[F], bool]
    pointers: Mapping[F, tuple[P, ...]]
    call_targets: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class Missing[F]:
    fact: F


@dataclass(frozen=True, slots=True)
class StillPointedAt[F, P]:
    fact: F
    pointer: P


@dataclass(frozen=True, slots=True)
class StillNeeded[F]:
    fact: F
    job: int


type Wait[F, P] = Missing[F] | StillPointedAt[F, P] | StillNeeded[F]


@dataclass(frozen=True, slots=True)
class Rounds:
    rounds: tuple[tuple[int, ...], ...]


@dataclass(frozen=True, slots=True)
class Stuck[F: Hashable, P: Hashable]:
    rounds: tuple[tuple[int, ...], ...]
    waits: Mapping[int, tuple[Wait[F, P], ...]]


def reachable[N: Hashable](found: set[N], more: Callable[[N], Iterable[N]]) -> set[N]:
    """Grow *found* along *more* until closed, and return it."""
    todo = list(found)
    while todo:
        for other in more(todo.pop()):
            if other not in found:
                found.add(other)
                todo.append(other)
    return found


@dataclass(slots=True)
class _Components[N: Hashable]:
    edges: Callable[[N], Iterable[N]]
    number: dict[N, int] = field(default_factory=dict)
    low: dict[N, int] = field(default_factory=dict)
    joined: dict[N, int] = field(default_factory=dict)
    stack: list[N] = field(default_factory=list)
    on_stack: set[N] = field(default_factory=set)
    todo: list[tuple[N, Iterator[N]]] = field(default_factory=list)

    def of(self, nodes: Sequence[N]) -> dict[N, int]:
        for root in nodes:
            if root not in self.number:
                self.visit(root)
                self.walk()
        return self.joined

    def visit(self, node: N) -> None:
        self.number[node] = self.low[node] = len(self.number)
        self.stack.append(node)
        self.on_stack.add(node)
        self.todo.append((node, iter(self.edges(node))))

    def walk(self) -> None:
        while self.todo:
            node, rest = self.todo[-1]
            after = next(rest, None)
            if after is None:
                self.leave(node)
            elif after not in self.number:
                self.visit(after)
            elif after in self.on_stack:
                self.low[node] = min(self.low[node], self.number[after])

    def leave(self, node: N) -> None:
        _ = self.todo.pop()
        if self.todo:
            parent = self.todo[-1][0]
            self.low[parent] = min(self.low[parent], self.low[node])
        if self.low[node] != self.number[node]:
            return
        while True:
            done = self.stack.pop()
            self.on_stack.discard(done)
            self.joined[done] = self.number[node]
            if done == node:
                return


def components[N: Hashable](
    nodes: Sequence[N], edges: Callable[[N], Iterable[N]]
) -> dict[N, int]:
    """Each node's strongly connected component, numbered by its first-visited node."""
    return _Components[N](edges).of(nodes)


def _index[K](index: dict[K, dict[int, None]], key: K, job: int) -> None:
    index.setdefault(key, {})[job] = None


@dataclass(slots=True)
class _Run[F: Hashable, P: Hashable]:
    jobs: Sequence[Job[F, P]]
    start: Start[F, P]
    pending: dict[int, None] = field(default_factory=dict)
    created: set[F] = field(default_factory=set)
    deleted: set[F] = field(default_factory=set)
    pointers: dict[F, dict[P, None]] = field(default_factory=dict)
    creators: dict[F, dict[int, None]] = field(default_factory=dict)
    needers: dict[F, dict[int, None]] = field(default_factory=dict)
    droppers: dict[tuple[F, P], dict[int, None]] = field(default_factory=dict)
    starters: dict[tuple[F, P], dict[int, None]] = field(default_factory=dict)
    starting_facts: dict[F, dict[int, None]] = field(default_factory=dict)
    targets: dict[str, dict[int, None]] = field(default_factory=dict)
    waits: dict[int, list[Wait[F, P]]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.pointers = {f: dict.fromkeys(ps) for f, ps in self.start.pointers.items()}
        for index, job in enumerate(self.jobs):
            self.pending[index] = None
            _index(self.targets, job.target, index)
            for fact in job.creates:
                _index(self.creators, fact, index)
            for fact in job.needs_before:
                _index(self.needers, fact, index)
            for pointer in job.stops_pointing:
                _index(self.droppers, pointer, index)
        deleted = {fact for job in self.jobs for fact in job.deletes}
        for index, job in enumerate(self.jobs):
            for fact, pointer in job.starts_pointing:
                key = fact, pointer
                if (
                    fact in deleted
                    and pointer not in self.pointers.get(fact, ())
                    and any(
                        key not in self.jobs[drop].starts_pointing
                        for drop in self.droppers.get(key, ())
                    )
                ):
                    _index(self.starters, key, index)
                    _index(self.starting_facts, fact, index)

    def run(self) -> Rounds | Stuck[F, P]:
        rounds: list[tuple[int, ...]] = []
        while self.pending:
            self.waits = {i: self.waits_of(i) for i in self.pending}
            ready = self.settle()
            chosen = self.choose(ready, self.waited(ready))
            if not chosen:
                return Stuck(
                    tuple(rounds),
                    {i: tuple(self.waits[i]) for i in self.pending if i not in ready},
                )
            self.send(chosen)
            rounds.append(chosen)
        return Rounds(tuple(rounds))

    def exists(self, fact: F) -> bool:
        return fact in self.created or (
            fact not in self.deleted and self.start.exists(fact)
        )

    def waits_of(self, index: int) -> list[Wait[F, P]]:
        job = self.jobs[index]
        found: list[Wait[F, P]] = [
            Missing(f) for f in job.needs_before if not self.exists(f)
        ]
        found.extend(
            Missing(f)
            for f in job.needs_at_write
            if f not in job.needs_before and not self.exists(f)
        )
        for pointing in job.stops_pointing.difference(job.starts_pointing):
            found.extend(
                StillNeeded(pointing[0], starter)
                for starter in self.starters.get(pointing, ())
                if starter != index
            )
        for fact in job.deletes:
            found.extend(
                StillNeeded(fact, starter)
                for starter in self.starting_facts.get(fact, ())
                if starter != index
            )
            found.extend(
                StillPointedAt(fact, p)
                for p in self.pointers.get(fact, ())
                if (fact, p) not in job.stops_pointing
            )
            found.extend(
                StillNeeded(fact, j) for j in self.needers.get(fact, ()) if j != index
            )
        return found

    def companions(self, index: int) -> list[int] | None:
        """The pending jobs of its own target that meet its waits, or None."""
        found: list[int] = []
        for wait in self.waits[index]:
            same = self.helpers(index, wait)
            if not same:
                return None
            found.extend(same)
        return found

    def helpers(self, index: int, wait: Wait[F, P]) -> list[int] | None:
        job = self.jobs[index]
        match wait:
            case StillPointedAt(fact=fact, pointer=pointer):
                by = self.droppers.get((fact, pointer), ())
            case Missing(fact=fact) if fact not in job.needs_before:
                by = self.creators.get(fact, ())
            case _:
                return None
        return [d for d in by if self.jobs[d].target == job.target]

    def settle(self) -> set[int]:
        ready = {i for i in self.pending if self.companions(i) is not None}
        left: dict[tuple[int, int], int] = {}
        supports: dict[int, list[tuple[int, int]]] = {}
        dropped: set[int] = set()
        for index in ready:
            for at, wait in enumerate(self.waits[index]):
                by = [d for d in self.helpers(index, wait) or () if d in ready]
                left[index, at] = len(by)
                for dropper in by:
                    supports.setdefault(dropper, []).append((index, at))
                if not by:
                    dropped.add(index)

        def unsupported(gone: int) -> list[int]:
            fallen: list[int] = []
            for at in supports.get(gone, ()):
                left[at] -= 1
                if left[at] == 0:
                    fallen.append(at[0])
            return fallen

        return ready - reachable(dropped, unsupported)

    def waited(self, ready: set[int]) -> set[int]:
        found: set[int] = set()
        for index in self.pending:
            if index in ready:
                continue
            for wait in self.waits[index]:
                if isinstance(wait, Missing):
                    found.update(self.creators.get(wait.fact, ()))
                elif isinstance(wait, StillPointedAt):
                    found.update(self.droppers.get((wait.fact, wait.pointer), ()))
                else:
                    found.add(wait.job)
        return found

    def choose(self, ready: set[int], waited: set[int]) -> tuple[int, ...]:
        chosen: list[int] = []
        for target, jobs in self.targets.items():
            here = [i for i in jobs if i in ready]
            if target in self.start.call_targets or len(here) == len(jobs):
                chosen.extend(here)
            else:
                chosen.extend(self.closed(here, waited))
        return tuple(sorted(chosen))

    def closed(self, here: list[int], waited: set[int]) -> set[int]:
        ids = set(here)
        goes_with: dict[int, list[int]] = {}
        needed_by: dict[int, list[int]] = {}
        cannot: set[int] = set()
        for index in here:
            anchors = [a for a in self.jobs[index].after if a in self.pending]
            if any(a not in ids for a in anchors):
                cannot.add(index)
            goes_with[index] = [
                other
                for other in (*(self.companions(index) or ()), *anchors)
                if other in ids
            ]
            for other in goes_with[index]:
                needed_by.setdefault(other, []).append(index)
        _ = reachable(cannot, lambda i: needed_by.get(i, ()))
        return reachable(
            {i for i in here if i in waited and i not in cannot},
            goes_with.__getitem__,
        )

    def send(self, chosen: tuple[int, ...]) -> None:
        sent = [self.jobs[i] for i in chosen]
        for index, job in zip(chosen, sent, strict=True):
            self.unindex(index, job)
        self.targets = {t: jobs for t, jobs in self.targets.items() if jobs}
        deleted = {f for j in sent for f in j.deletes}
        created = {f for j in sent for f in j.creates}
        self.deleted = (self.deleted | deleted) - created
        self.created = (self.created - deleted) | created
        for fact, pointer in (p for j in sent for p in j.stops_pointing):
            _ = self.pointers.get(fact, {}).pop(pointer, None)
        for fact, pointer in (p for j in sent for p in j.starts_pointing):
            self.pointers.setdefault(fact, {})[pointer] = None

    def unindex(self, index: int, job: Job[F, P]) -> None:
        del self.pending[index]
        del self.targets[job.target][index]
        for fact in job.creates:
            del self.creators[fact][index]
        for fact in job.needs_before:
            del self.needers[fact][index]
        for pointer in job.stops_pointing:
            del self.droppers[pointer][index]
        for fact, pointer in job.starts_pointing:
            starters = self.starters.get((fact, pointer))
            if starters is not None and index in starters:
                del starters[index]
                _ = self.starting_facts[fact].pop(index, None)


def order[F: Hashable, P: Hashable](
    jobs: Sequence[Job[F, P]], start: Start[F, P]
) -> Rounds | Stuck[F, P]:
    """The rounds that send *jobs* from *start*, or where they stick."""
    return _Run(jobs, start).run()
