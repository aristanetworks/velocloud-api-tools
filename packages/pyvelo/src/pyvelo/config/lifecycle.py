"""Each resource's life in a run, worked out once.

life = where a resource stands between its files, the store and the VCO;
line = its ids line: none, a pending create, or a VCO ID; recorded = it has a
last-applied state; guard = whether its building reading still matches the VCO;
read = how the VCO's object was found: by its recorded ID, or by name with no ID.
"""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, Literal

from pyvelo.config.compare import Action, ResourceComparison
from pyvelo.config.model import ResourceKey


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


type Refusing = Literal[Life.REPLACED, Life.LOST_UNMARKED]
REFUSING: Final[frozenset[Refusing]] = frozenset({Life.REPLACED, Life.LOST_UNMARKED})


@dataclass(frozen=True)
class Refusal:
    """A resource whose life refuses the whole run, with the IDs that show why."""

    key: ResourceKey
    life: Refusing
    recorded: int
    """The VCO ID on the resource's ID line."""
    found: int | None
    """The ID of the object now under the resource's name; None if there is none."""

    def render(self) -> str:
        """The refusal as the run prints it."""
        if self.life is Life.REPLACED:
            return (
                f"{self.key.label}: replaced outside the run: its ID line holds"
                f" {self.recorded}, but the VCO object with its name has ID"
                f" {self.found}; restore the object or drop its line"
            )
        return (
            f"{self.key.label}: the object this run created (ID {self.recorded}) is"
            " gone or renamed; restore it or drop its line"
        )


def scheduled_life(life: Life, *, held: bool, stepped: bool) -> Life:
    """*life* once scheduled; *held* = a change the files make is held unread."""
    return Life.STUCK if life in ON_RECORD and held and not stepped else life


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
