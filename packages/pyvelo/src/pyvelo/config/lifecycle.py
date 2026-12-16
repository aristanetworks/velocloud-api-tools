"""Each resource's life in a run, worked out once, and what the store gets in it.

life = where a resource stands between its files, the store and the VCO;
line = its ids line: none, a pending create, or a VCO ID; recorded = it has a
last-applied state; guard = whether its building reading still matches the VCO;
store write = what the store gets for a resource after a step or with none.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Final, NamedTuple

from pyvelo.config.compare import Action, ResourceComparison
from pyvelo.config.guard import Guarded, blocked, guarded, refreshed
from pyvelo.config.load import Documents
from pyvelo.config.model import ResourceKey
from pyvelo.config.read import Seen, observed_flat
from pyvelo.config.state import Building, State


class Life(StrEnum):
    """Where one resource stands in a run."""

    ABSENT = "absent"
    FOREIGN = "foreign"
    NOT_OURS = "not ours"
    TO_CREATE = "to create"
    PENDING = "pending"
    UNMARKED = "unmarked"
    BUILDING = "being built"
    GUARDED = "guarded"
    WAITING = "waiting"
    ABANDONED = "abandoned"
    GONE = "gone"
    RECORDED = "recorded"
    MISSING = "missing"
    REMOVING = "removing"
    LOST_UNMARKED = "lost while unmarked"


UNRECORDED: Final = frozenset(
    {Life.UNMARKED, Life.BUILDING, Life.GUARDED, Life.ABANDONED, Life.LOST_UNMARKED}
)
UNDER_CONSTRUCTION: Final = frozenset(
    {Life.TO_CREATE, Life.UNMARKED, Life.BUILDING, Life.LOST_UNMARKED}
)
_LEAVING: Final = frozenset({Life.ABANDONED, Life.REMOVING})


class Line(StrEnum):
    """A resource's ids line."""

    NONE = "none"
    PENDING = "pending"
    ID = "id"


class Guard(StrEnum):
    """The guard's verdict on a resource's building reading."""

    NONE = "no building file"
    PASSES = "passes"
    DIFFERS = "differs"


@dataclass(frozen=True)
class Facts:
    """One resource's inputs to its life."""

    stated: bool
    read: bool
    line: Line
    recorded: bool
    guard: Guard
    waits: bool
    """The files reference a guarded resource, directly or through others."""


@dataclass(frozen=True)
class Impossible:
    """An input the store and the run never produce, and why."""

    reason: str


class LifecycleError(ValueError):
    """A resource whose inputs are impossible, named with the reason."""


type _Rule[I, O] = tuple[Callable[[I], bool], O]


def _first[I, O](rules: Sequence[_Rule[I, O]], value: I) -> O:
    for applies, outcome in rules:
        if applies(value):
            return outcome
    message = f"no row for {value}"
    raise LookupError(message)


_LIVES: Final[tuple[_Rule[Facts, Life | Impossible], ...]] = (
    (lambda f: f.waits and not f.stated, Impossible("waits, but is not stated")),
    (
        lambda f: f.line is Line.PENDING and f.recorded,
        Impossible("a pending create with a recorded state"),
    ),
    (
        lambda f: f.line is Line.PENDING and f.guard is not Guard.NONE,
        Impossible("a pending create with a building file"),
    ),
    (lambda f: f.line is Line.PENDING, Life.PENDING),
    (
        lambda f: f.line is Line.NONE and f.recorded,
        Impossible("a recorded state with no ID line"),
    ),
    (lambda f: f.line is Line.ID and not f.stated and not f.read, Life.GONE),
    (
        lambda f: not f.recorded and f.line is Line.ID and f.guard is Guard.DIFFERS,
        Life.GUARDED,
    ),
    (lambda f: f.waits, Life.WAITING),
    (lambda f: f.line is Line.NONE and f.stated and f.read, Life.NOT_OURS),
    (lambda f: f.line is Line.NONE and f.stated, Life.TO_CREATE),
    (lambda f: f.line is Line.NONE and f.read, Life.FOREIGN),
    (lambda f: f.line is Line.NONE, Life.ABSENT),
    (lambda f: f.recorded and f.stated and f.read, Life.RECORDED),
    (lambda f: f.recorded and f.stated, Life.MISSING),
    (lambda f: f.recorded, Life.REMOVING),
    (lambda f: not f.stated, Life.ABANDONED),
    (lambda f: not f.read, Life.LOST_UNMARKED),
    (lambda f: f.guard is Guard.PASSES, Life.BUILDING),
    (lambda _: True, Life.UNMARKED),
)


def life_of(facts: Facts) -> Life | Impossible:
    """The one life *facts* give, or why they cannot occur."""
    return _first(_LIVES, facts)


def possible[T](outcome: T | Impossible, key: ResourceKey) -> T:
    """*outcome*, or a `LifecycleError` naming *key* if it is impossible."""
    if isinstance(outcome, Impossible):
        message = f"{key.label}: {outcome.reason}"
        raise LifecycleError(message)
    return outcome


@dataclass(frozen=True)
class Lives:
    """Every resource's life in one run, the guard's findings and refreshed readings."""

    by_key: Mapping[ResourceKey, Life]
    blocked: tuple[Guarded, ...]
    fresh: Mapping[ResourceKey, Building]

    def keys(self, *of: Life) -> frozenset[ResourceKey]:
        """The resources whose life is one of *of*."""
        return frozenset(key for key, life in self.by_key.items() if life in of)


def facts_of(key: ResourceKey, state: State, documents: Documents, seen: Seen) -> Facts:
    """*key*'s inputs from the store, the files and the reading, before the guard."""
    line = Line.PENDING if key in state.pending else Line.NONE
    return Facts(
        stated=documents.get(key) is not None,
        read=key in seen,
        line=Line.ID if key in state.ids else line,
        recorded=key in state.previous,
        guard=Guard.NONE,
        waits=False,
    )


def lives(state: State, documents: Documents, seen: Seen) -> Lives:
    """Each resource's life, after the claim and the forget; impossible inputs raise."""
    observed = {key: observed_flat(o) for key, o in seen.items()}
    unrecorded = state.created_not_applied
    fresh = refreshed(state, observed, documents, unrecorded)
    after = replace(state, building={**state.building, **fresh})
    held = blocked(guarded(after, observed, unrecorded), documents)
    verdicts = {key: Guard.PASSES for key in unrecorded if key in after.building}
    verdicts |= {g.key: Guard.DIFFERS for g in held if g.needs is None}
    waiting = {g.key for g in held if g.needs is not None}
    stated = {key for key, _ in documents.resources()}
    keys = (
        stated | seen.keys() | state.ids.keys() | state.pending | state.previous.keys()
    )
    by_key: dict[ResourceKey, Life] = {}
    for key in keys:
        facts = replace(
            facts_of(key, state, documents, seen),
            guard=verdicts.get(key, Guard.NONE),
            waits=key in waiting,
        )
        by_key[key] = possible(life_of(facts), key)
    return Lives(by_key, held, fresh)


def planned_life(
    comparison: ResourceComparison | None, *, stated: bool, recorded: bool
) -> Life:
    """The life the plan's *comparison* shows, as the recorder sees it.

    Lives the comparison cannot tell apart share every store write, so one stands
    for the others: being built for unmarked, to create for lost while unmarked.
    A resource the plan leaves out is unchanged: recorded, or absent.
    """
    if comparison is None:
        return Life.RECORDED if recorded else Life.ABSENT
    if comparison.action is Action.FORGET:
        return Life.GONE
    if not stated:
        return Life.ABANDONED if comparison.abandoned else Life.REMOVING
    if comparison.new and not recorded:
        return Life.TO_CREATE if comparison.action is Action.CREATE else Life.BUILDING
    if comparison.action is Action.MISSING:
        return Life.MISSING
    return Life.RECORDED if recorded else Life.NOT_OURS


class StepKind(StrEnum):
    """What a verified step did to its resource."""

    CREATE = "create"
    CALL = "call"
    WRITE = "write"
    DELETE = "delete"


class StoreWrite(StrEnum):
    """What the store gets for one resource."""

    NOTHING = "nothing"
    RECORD_WHOLE = "the files as the state, building file removed"
    RECORD_AFTER = "the files as the state, held paths kept from the last state"
    RECORD_CHANGES = "the last state with the step's changes"
    FORGET = "forget: building file, state, then line"


class _Verified(NamedTuple):
    life: Life
    kind: StepKind
    last: bool


_AFTER_VERIFY: Final[tuple[_Rule[_Verified, StoreWrite | Impossible], ...]] = (
    (lambda v: v.kind is StepKind.DELETE, StoreWrite.FORGET),
    (
        lambda v: v.life in _LEAVING,
        Impossible("a resource no longer stated gets only its delete"),
    ),
    (
        lambda v: v.life in UNDER_CONSTRUCTION and v.last,
        StoreWrite.RECORD_WHOLE,
    ),
    (lambda v: v.life in UNDER_CONSTRUCTION, StoreWrite.NOTHING),
    (
        lambda v: v.life is Life.RECORDED and v.kind is StepKind.CREATE,
        Impossible("a create is planned only for a resource with no state"),
    ),
    (lambda v: v.life is Life.RECORDED and v.last, StoreWrite.RECORD_AFTER),
    (lambda v: v.life is Life.RECORDED, StoreWrite.RECORD_CHANGES),
    (lambda _: True, Impossible("no step is scheduled for it")),
)


def after_verify(life: Life, kind: StepKind, *, last: bool) -> StoreWrite | Impossible:
    """What a verified step of *kind* writes for its resource in *life*."""
    return _first(_AFTER_VERIFY, _Verified(life, kind, last))


class _Unstepped(NamedTuple):
    life: Life
    changes: bool
    settled: bool


_UNSTEPPED: Final[tuple[_Rule[_Unstepped, StoreWrite | Impossible], ...]] = (
    (
        lambda u: u.life is Life.GONE,
        Impossible("forgotten before planning; never planned"),
    ),
    (lambda u: u.life in _LEAVING, StoreWrite.NOTHING),
    (
        lambda u: u.life in UNDER_CONSTRUCTION and not u.changes,
        StoreWrite.RECORD_WHOLE,
    ),
    (lambda u: u.settled, StoreWrite.RECORD_AFTER),
    (lambda _: True, StoreWrite.NOTHING),
)


def unstepped(life: Life, *, changes: bool, settled: bool) -> StoreWrite | Impossible:
    """What a resource with no steps gets after a run that did every step."""
    return _first(_UNSTEPPED, _Unstepped(life, changes, settled))
