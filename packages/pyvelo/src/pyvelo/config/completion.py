"""When a run completes a profile module with the release's fill, as a table.

The table covers a profile module that the release's fill covers; anything else
gets `NOTHING`. complies = the read module holds every key of the fill (only
the fill's keys, never deeper); recorded = the state records the module complete.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from itertools import product
from typing import Final


class WriteKind(StrEnum):
    """The run's write of the module."""

    NONE = "none"
    ORDINARY = "ordinary"
    CREATION = "creation"
    """A new profile's first write of the module."""


class FillAction(StrEnum):
    """Where the fill goes."""

    NONE = "none"
    IN_WRITE = "in the write"
    NO_OP_WRITE = "no-op write"
    """A write that sends the module as read, with the fill under it."""


class Record(StrEnum):
    """What the state records for the module after the run."""

    NONE = "none"
    COMPLETED = "completed"


@dataclass(frozen=True)
class Inputs:
    """One profile module's inputs to its completion."""

    in_files: bool
    """The profile is in the files."""
    write: WriteKind
    recorded: bool
    complies: bool
    completing: bool
    """The run was asked to complete."""


@dataclass(frozen=True)
class Decision:
    """What a run does about one profile module's completion."""

    fill: FillAction
    listed: bool
    """The plan lists the module as not complying."""
    record: Record

    @property
    def write_line(self) -> bool:
        """The write's step line names the blocks the fill adds."""
        return self.fill is not FillAction.NONE


class CompletionError(ValueError):
    """Completion inputs that cannot occur, named with the reason."""


def impossible(inputs: Inputs) -> str | None:
    """Why *inputs* cannot occur, or None if they can."""
    if not inputs.in_files and inputs.write is not WriteKind.NONE:
        return "a write of a profile that is not in the files"
    if inputs.write is WriteKind.CREATION and (inputs.recorded or inputs.complies):
        return "a creation write of a module recorded complete or complying"
    return None


_NO: Final = (False,)
_YES: Final = (True,)
_EITHER: Final = (False, True)
_NONE: Final = (WriteKind.NONE,)
_ORDINARY: Final = (WriteKind.ORDINARY,)
_CREATION: Final = (WriteKind.CREATION,)


@dataclass(frozen=True)
class Row:
    """A row of the table: the input values it matches and its decision."""

    in_files: tuple[bool, ...]
    write: tuple[WriteKind, ...]
    recorded: tuple[bool, ...]
    complies: tuple[bool, ...]
    completing: tuple[bool, ...]
    decision: Decision

    def inputs(self) -> tuple[Inputs, ...]:
        """Every input this row matches."""
        cells = (
            self.in_files,
            self.write,
            self.recorded,
            self.complies,
            self.completing,
        )
        return tuple(Inputs(*values) for values in product(*cells))

    def matches(self, inputs: Inputs) -> bool:
        """This row covers *inputs*."""
        return (
            inputs.in_files in self.in_files
            and inputs.write in self.write
            and inputs.recorded in self.recorded
            and inputs.complies in self.complies
            and inputs.completing in self.completing
        )


NOTHING: Final = Decision(FillAction.NONE, listed=False, record=Record.NONE)
"""Also the decision for an edge, an uncovered module, or a release with no fill."""
_FILLED: Final = Decision(FillAction.IN_WRITE, listed=False, record=Record.COMPLETED)
_RECORDED: Final = Decision(FillAction.NONE, listed=False, record=Record.COMPLETED)
_LISTED: Final = Decision(FillAction.NONE, listed=True, record=Record.NONE)
_NO_OP: Final = Decision(FillAction.NO_OP_WRITE, listed=False, record=Record.COMPLETED)

ROWS: Final = (
    Row(_NO, _NONE, _EITHER, _EITHER, _EITHER, NOTHING),
    Row(_YES, _CREATION, _NO, _NO, _EITHER, _FILLED),
    Row(_YES, _ORDINARY, _NO, _NO, _EITHER, _FILLED),
    Row(_YES, _ORDINARY, _NO, _YES, _EITHER, _RECORDED),
    Row(_YES, _ORDINARY, _YES, _YES, _EITHER, NOTHING),
    Row(_YES, _ORDINARY, _YES, _NO, _NO, _LISTED),
    Row(_YES, _ORDINARY, _YES, _NO, _YES, _FILLED),
    Row(_YES, _NONE, _EITHER, _NO, _NO, _LISTED),
    Row(_YES, _NONE, _EITHER, _NO, _YES, _NO_OP),
    Row(_YES, _NONE, _NO, _YES, _YES, _RECORDED),
    Row(_YES, _NONE, _NO, _YES, _NO, NOTHING),
    Row(_YES, _NONE, _YES, _YES, _EITHER, NOTHING),
)

_BY_INPUTS: Final[Mapping[Inputs, Decision]] = {
    inputs: row.decision
    for row in ROWS
    for inputs in row.inputs()
    if impossible(inputs) is None
}


def decide(inputs: Inputs) -> Decision:
    """The table's decision for *inputs*; `CompletionError` if they cannot occur."""
    reason = impossible(inputs)
    if reason is not None:
        message = f"{inputs}: {reason}"
        raise CompletionError(message)
    return _BY_INPUTS[inputs]
