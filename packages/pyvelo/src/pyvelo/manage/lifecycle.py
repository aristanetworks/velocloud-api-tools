"""Each resource's life in a run, worked out once.

life = where a resource stands between its files, the store and the VCO;
line = its ids line: none, a pending create, or a VCO ID; recorded = it has a
last-applied state; unfinished = its create is marked as not finished;
guard = whether its building reading still matches the VCO;
read = how the VCO's object was found: by its recorded ID, or by name with no ID.
"""

from collections.abc import Callable, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, Literal

from pyvelo.manage.compare import ResourceComparison
from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.life import ON_RECORD, UNDER_CONSTRUCTION, Life
from pyvelo.manage.model import ResourceKey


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
    unfinished: bool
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
    (
        lambda f: f.unfinished and f.line is not Line.ID,
        Impossible("an unfinished create with no ID"),
    ),
    (
        lambda f: f.unfinished and f.recorded,
        Impossible("an unfinished create with a recorded state"),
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
            f.line is Line.ID
            and not (f.recorded or f.unfinished)
            and f.read is not Read.NOT_READ
        ),
        Life.UNRECORDED,
    ),
    (
        lambda f: f.unfinished and (f.guard is Guard.DIFFERS or f.read is Read.RENAMED),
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
                f" {self.found}; restore the object, or take it out of the files"
                " and list it under stop_managing"
            )
        return (
            f"{self.key.label}: its ID line holds {self.recorded}, but no object in"
            " the VCO has that ID; restore the object, or take it out of the files"
        )


def scheduled_life(
    life: Life,
    *,
    held: AbstractSet[FieldPath],
    stepped: AbstractSet[FieldPath] | None,
) -> Life:
    """*life* once scheduled: stuck when a field in *held* has no step in *stepped*.

    *held* = the fields of the changes the files make that a hold keeps unwritten;
    *stepped* = the fields the resource's steps write, None when it has no steps. A
    resource being built is stuck only without steps: its last step records it.
    """
    if life in UNDER_CONSTRUCTION:
        return Life.STUCK if held and stepped is None else life
    return Life.STUCK if life in ON_RECORD and not held <= (stepped or set()) else life


def planned_life(comparison: ResourceComparison | None, *, recorded: bool) -> Life:
    """The life the plan's *comparison* shows, once *recorded* in this run.

    A guarded resource is recorded as one being built; a resource the plan
    leaves out is unchanged: recorded, or absent.
    """
    if comparison is None:
        return Life.RECORDED if recorded else Life.ABSENT
    if recorded and comparison.life in UNDER_CONSTRUCTION:
        return Life.RECORDED
    return Life.BUILDING if comparison.life is Life.GUARDED else comparison.life
