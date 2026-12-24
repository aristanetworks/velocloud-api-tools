"""One resource's life in a run: where it stands between its files, store and VCO."""

from enum import StrEnum
from typing import Final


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
    UNRECORDED = "unrecorded"
    """An ID with no mark and no recorded values, its object read."""


UNDER_CONSTRUCTION: Final = frozenset(
    {Life.TO_CREATE, Life.UNMARKED, Life.BUILDING, Life.LOST_UNMARKED}
)
NOT_YET_RECORDED: Final = UNDER_CONSTRUCTION | {Life.GUARDED}
LEAVING: Final = frozenset({Life.ABANDONED, Life.REMOVING})
ON_RECORD: Final = frozenset({Life.RECORDED, Life.RENAMED, Life.STUCK})
