"""Each resource's life in a run, worked out once.

life = where a resource stands between its files, the store and the VCO;
line = its ids line: none, a pending create, or a VCO ID; recorded = it has a
last-applied state; guard = whether its building reading still matches the VCO;
read = how the VCO's object was found: by its recorded ID, or by name with no ID.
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
    RENAMED = "renamed outside"
    REPLACED = "replaced outside"
    STUCK = "stuck"


UNDER_CONSTRUCTION: Final = frozenset(
    {Life.TO_CREATE, Life.UNMARKED, Life.BUILDING, Life.LOST_UNMARKED}
)
LEAVING: Final = frozenset({Life.ABANDONED, Life.REMOVING})
ON_RECORD: Final = frozenset({Life.RECORDED, Life.RENAMED, Life.STUCK})


class Line(StrEnum):
    """A resource's ids line."""

    NONE = "none"
    PENDING = "pending"
    ID = "id"


class Read(StrEnum):
    """How the VCO's object for a resource was read."""

    NOT_READ = "not read"
    READ = "read under its name"
    RENAMED = "read by its recorded ID under another name"
    REPLACED = "its name read under an ID that is not on its line"


class Guard(StrEnum):
    """The guard's verdict on a resource's building reading, when it checks one."""

    NONE = "not checked"
    PASSES = "passes"
    DIFFERS = "differs"


@dataclass(frozen=True)
class Facts:
    """One resource's inputs to its life."""

    stated: bool
    read: Read
    line: Line
    recorded: bool
    guard: Guard
    waits: bool
    """The files reference a guarded resource, directly or through others."""


@dataclass(frozen=True)
class Impossible:
    """An input the store and the run never produce, and why."""

    reason: str


_BY_ID: Final = frozenset({Read.RENAMED, Read.REPLACED})


class LifecycleError(ValueError):
    """A resource whose inputs are impossible, named with the reason."""


type Rule[I, O] = tuple[Callable[[I], bool], O]


def first_match[I, O](rules: Sequence[Rule[I, O]], value: I) -> O:
    """The outcome of the first of *rules* that applies to *value*."""
    for applies, outcome in rules:
        if applies(value):
            return outcome
    message = f"no row for {value}"
    raise LookupError(message)


_LIVES: Final[tuple[Rule[Facts, Life | Impossible], ...]] = (
    (lambda f: f.waits and not f.stated, Impossible("waits, but is not stated")),
    (
        lambda f: f.line is not Line.ID and f.read in _BY_ID,
        Impossible("a reading by recorded ID with no ID line"),
    ),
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
    (lambda f: f.read is Read.REPLACED, Life.REPLACED),
    (
        lambda f: f.line is Line.ID and not f.stated and f.read is Read.NOT_READ,
        Life.GONE,
    ),
    (
        lambda f: (
            not f.recorded
            and f.line is Line.ID
            and (f.guard is Guard.DIFFERS or f.read is Read.RENAMED)
        ),
        Life.GUARDED,
    ),
    (lambda f: f.waits, Life.WAITING),
    (lambda f: f.line is Line.NONE and f.stated and f.read is Read.READ, Life.NOT_OURS),
    (lambda f: f.line is Line.NONE and f.stated, Life.TO_CREATE),
    (lambda f: f.line is Line.NONE and f.read is Read.READ, Life.FOREIGN),
    (lambda f: f.line is Line.NONE, Life.ABSENT),
    (lambda f: f.recorded and f.stated and f.read is Read.RENAMED, Life.RENAMED),
    (lambda f: f.recorded and f.stated and f.read is Read.READ, Life.RECORDED),
    (lambda f: f.recorded and f.stated, Life.MISSING),
    (lambda f: f.recorded, Life.REMOVING),
    (lambda f: not f.stated, Life.ABANDONED),
    (lambda f: f.read is Read.NOT_READ, Life.LOST_UNMARKED),
    (lambda f: f.guard is Guard.PASSES, Life.BUILDING),
    (lambda f: f.guard is Guard.NONE, Life.UNMARKED),
)


def life_of(facts: Facts) -> Life | Impossible:
    """The one life *facts* give, or why they cannot occur."""
    return first_match(_LIVES, facts)


def possible[T](outcome: T | Impossible, key: ResourceKey) -> T:
    """*outcome*, or a `LifecycleError` naming *key* if it is impossible."""
    if isinstance(outcome, Impossible):
        message = f"{key.label}: {outcome.reason}"
        raise LifecycleError(message)
    return outcome


@dataclass(frozen=True)
class Lives:
    """Every resource's life in one run, the guard's findings, readings and refusals."""

    by_key: Mapping[ResourceKey, Life]
    blocked: tuple[Guarded, ...]
    fresh: Mapping[ResourceKey, Building]

    def keys(self, *of: Life) -> frozenset[ResourceKey]:
        """The resources whose life is one of *of*."""
        return frozenset(key for key, life in self.by_key.items() if life in of)


def facts_of(  # noqa: PLR0913 (one resource's inputs)
    key: ResourceKey,
    state: State,
    documents: Documents,
    seen: Seen,
    *,
    guard: Guard = Guard.NONE,
    waits: bool = False,
) -> Facts:
    """*key*'s inputs from the store, the files, the reading and the guard."""
    line = Line.PENDING if key in state.pending else Line.NONE
    return Facts(
        stated=documents.get(key) is not None,
        read=Read.READ if key in seen else Read.NOT_READ,
        line=Line.ID if key in state.ids else line,
        recorded=key in state.previous,
        guard=guard,
        waits=waits,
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
        facts = facts_of(
            key,
            state,
            documents,
            seen,
            guard=verdicts.get(key, Guard.NONE),
            waits=key in waiting,
        )
        by_key[key] = possible(life_of(facts), key)
    return Lives(by_key, held, fresh)


class _Scheduled(NamedTuple):
    life: Life
    held: bool
    stepped: bool


_AFTER_SCHEDULE: Final[tuple[Rule[_Scheduled, Life | None], ...]] = (
    (lambda s: s.life in ON_RECORD and s.held and not s.stepped, Life.STUCK),
    (lambda _: True, None),
)


def scheduled_life(life: Life, *, held: bool, stepped: bool) -> Life:
    """*life* once scheduled; *held* = a change the files make is held unread."""
    found = first_match(_AFTER_SCHEDULE, _Scheduled(life, held, stepped))
    return life if found is None else found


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
