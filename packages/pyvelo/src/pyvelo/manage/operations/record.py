"""What every operation states about itself, checked by the type checker.

Record: phase (build or remove), writes (the binding field the call sets),
created (what a create leaves: empty, the record fields, or the whole resource),
verified_by (how the re-read checks the call), rights (what the VCO asks of
the token for every call of the step), needs, describe, and done (whether the
operations a reading shows, `shown`, already hold its effect).
"""

from typing import ClassVar, Literal, Protocol

from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.rights import Right

type Phase = Literal["build", "remove"]
type Created = Literal["empty", "record", "whole"]
type VerifiedBy = Literal["created", "deleted", "written", "shown", "renamed", "unread"]
type Shown = frozenset[OperationRecord]


class OperationRecord(Protocol):
    """What the engine knows about an operation, besides its call."""

    phase: ClassVar[Phase]
    writes: ClassVar[FieldPath | None]
    created: ClassVar[Created | None]
    verified_by: ClassVar[VerifiedBy]
    rights: ClassVar[frozenset[Right]]
    resource: ResourceKey

    def needs(self) -> frozenset[ResourceKey]:
        """The other resources the call refers to."""
        ...

    def describe(self) -> str:
        """The text of the step that makes the call."""
        ...

    def done(self, shown: Shown, /) -> bool:
        """Whether *shown*, what a reading shows done, already holds the effect."""
        ...
