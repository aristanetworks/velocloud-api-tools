"""What the store gets for a resource before a step, after it, or with none.

store write = one write to the store for one resource; step kind = what a step
does to its resource: create it, rename it, call on it, write a module of it, or
delete it; in between = the first of the two device settings writes of a hub swap.
What a profile's write does to its edges is stored apart: see `profile_effects`.
"""

from enum import StrEnum
from typing import Final, NamedTuple

from pyvelo.manage.life import LEAVING, ON_RECORD, UNDER_CONSTRUCTION, Life
from pyvelo.manage.lifecycle import Impossible, Rule, first_match


class StepKind(StrEnum):
    """What a step does to its resource."""

    CREATE = "create"
    RENAME = "rename"
    CALL = "call"
    WRITE = "write"
    IN_BETWEEN = "write of what neither the files nor the last state hold"
    DELETE = "delete"


class StoreWrite(StrEnum):
    """What the store gets for one resource."""

    NOTHING = "nothing"
    PENDING = "the ids line: a create about to be sent"
    DROP_LINE = "the ids line dropped: a create that sent nothing"
    MARK_SENDING = "the building file: the current reading and the step in flight"
    DROP_MARK = "the building file dropped: a write that sent nothing"
    RECORD_WHOLE = "the files as the state, which ends the building"
    RECORD_AFTER = "the files as the state, held paths kept from the last state"
    RECORD_CHANGES = "the last state with the step's changes"
    FORGET = "everything held for the resource dropped"


_CREATE_ON_RECORD: Final = Impossible(
    "a create is planned only for a resource with no state"
)


class _Sent(NamedTuple):
    life: Life
    kind: StepKind


type _SentRule = Rule[_Sent, StoreWrite | Impossible]


class _Verified(NamedTuple):
    life: Life
    kind: StepKind
    last: bool


_RENAME_UNRECORDED: Final = Impossible(
    "a rename is planned only for a resource on record"
)


def _renames_unrecorded(step: _Sent | _Verified) -> bool:
    return step.kind is StepKind.RENAME and step.life not in ON_RECORD


def _create_and_rename_rows(
    building: StoreWrite,
) -> tuple[_SentRule, _SentRule, _SentRule]:
    """A create's rows, *building* under construction, then a rename's refusal."""
    return (
        (
            lambda s: s.kind is StepKind.CREATE and s.life in UNDER_CONSTRUCTION,
            building,
        ),
        (lambda s: s.kind is StepKind.CREATE, _CREATE_ON_RECORD),
        (_renames_unrecorded, _RENAME_UNRECORDED),
    )


_BEFORE_SEND: Final[tuple[_SentRule, ...]] = (
    *_create_and_rename_rows(StoreWrite.PENDING),
    (
        lambda s: s.kind is not StepKind.DELETE and s.life in UNDER_CONSTRUCTION,
        StoreWrite.MARK_SENDING,
    ),
    (
        lambda s: s.kind is StepKind.IN_BETWEEN and s.life in ON_RECORD,
        StoreWrite.MARK_SENDING,
    ),
    (lambda _: True, StoreWrite.NOTHING),
)


def before_send(life: Life, kind: StepKind) -> StoreWrite | Impossible:
    """What the store gets before a step of *kind* on a resource in *life* is sent."""
    return first_match(_BEFORE_SEND, _Sent(life, kind))


_UNSENT: Final[tuple[_SentRule, ...]] = (
    *_create_and_rename_rows(StoreWrite.DROP_LINE),
    (
        lambda s: s.kind is StepKind.IN_BETWEEN and s.life in ON_RECORD,
        StoreWrite.DROP_MARK,
    ),
    (lambda _: True, StoreWrite.NOTHING),
)


def after_unsent(life: Life, kind: StepKind) -> StoreWrite | Impossible:
    """What the store gets when a step of *kind* failed with nothing sent."""
    return first_match(_UNSENT, _Sent(life, kind))


_AFTER_VERIFY: Final[tuple[Rule[_Verified, StoreWrite | Impossible], ...]] = (
    (lambda v: v.kind is StepKind.DELETE, StoreWrite.FORGET),
    (_renames_unrecorded, _RENAME_UNRECORDED),
    (
        lambda v: v.life in LEAVING,
        Impossible("a resource no longer stated gets only its delete"),
    ),
    (
        lambda v: v.life in UNDER_CONSTRUCTION and v.last,
        StoreWrite.RECORD_WHOLE,
    ),
    (lambda v: v.life in UNDER_CONSTRUCTION, StoreWrite.NOTHING),
    (lambda v: v.life in ON_RECORD and v.kind is StepKind.CREATE, _CREATE_ON_RECORD),
    (lambda v: v.life in ON_RECORD and v.last, StoreWrite.RECORD_AFTER),
    (lambda v: v.life in ON_RECORD, StoreWrite.RECORD_CHANGES),
    (lambda _: True, Impossible("no step is scheduled for it")),
)


def after_verify(life: Life, kind: StepKind, *, last: bool) -> StoreWrite | Impossible:
    """What a verified step of *kind* writes for its resource in *life*."""
    return first_match(_AFTER_VERIFY, _Verified(life, kind, last))


class _Unstepped(NamedTuple):
    life: Life
    changes: bool
    settled: bool


_UNSTEPPED: Final[tuple[Rule[_Unstepped, StoreWrite | Impossible], ...]] = (
    (
        lambda u: u.life is Life.GONE,
        Impossible("forgotten before planning; never planned"),
    ),
    (lambda u: u.life in LEAVING, StoreWrite.NOTHING),
    (
        lambda u: u.life in UNDER_CONSTRUCTION and not u.changes,
        StoreWrite.RECORD_WHOLE,
    ),
    (lambda u: u.settled, StoreWrite.RECORD_AFTER),
    (lambda _: True, StoreWrite.NOTHING),
)


def unstepped(life: Life, *, changes: bool, settled: bool) -> StoreWrite | Impossible:
    """What a resource with no steps gets after a run that did every step."""
    return first_match(_UNSTEPPED, _Unstepped(life, changes, settled))
