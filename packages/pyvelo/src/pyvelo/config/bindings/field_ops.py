"""Field operations: the operations a change of one binding field's value needs."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Protocol, TypeIs

from pyvelo.config.bindings import BY_KIND
from pyvelo.config.model import ResourceKey
from pyvelo.config.operations import Outcomes
from pyvelo.config.ownership import Kind


class FieldOperations(Protocol):
    """The operations a change of one binding field needs, from its two values."""

    @property
    def on_segment(self) -> bool:
        """Whether the field is a segment's, not the resource's."""
        ...

    def __call__(
        self,
        resource: ResourceKey,
        segment: str | None,
        before: object,
        after: object,
        /,
    ) -> Outcomes:
        """The operations that take the field from *before* to *after*."""
        ...


@dataclass(frozen=True)
class ResourceFieldOperations[T]:
    """Operations of a resource field whose values are `T` (checked by *holds*)."""

    holds: Callable[[object], TypeIs[T]]
    make: Callable[[ResourceKey, T | None, T | None], Outcomes]

    @property
    def on_segment(self) -> bool:
        """False: the field is the resource's."""
        return False

    def __call__(
        self,
        resource: ResourceKey,
        _segment: str | None,
        before: object,
        after: object,
        /,
    ) -> Outcomes:
        """The operations for the field's two values; the segment is not used."""
        return self.make(
            resource, _narrowed(self.holds, before), _narrowed(self.holds, after)
        )


@dataclass(frozen=True)
class SegmentFieldOperations[T]:
    """Operations of a segment field whose values are `T` (checked by *holds*)."""

    holds: Callable[[object], TypeIs[T]]
    make: Callable[[ResourceKey, str, T | None, T | None], Outcomes]

    @property
    def on_segment(self) -> bool:
        """True: the field is a segment's."""
        return True

    def __call__(
        self,
        resource: ResourceKey,
        segment: str | None,
        before: object,
        after: object,
        /,
    ) -> Outcomes:
        """The operations for the field's two values on *segment*."""
        if segment is None:
            raise ValueError(f"{resource.label}: a segment field needs its segment")
        before_value = _narrowed(self.holds, before)
        return self.make(resource, segment, before_value, _narrowed(self.holds, after))


def _narrowed[T](holds: Callable[[object], TypeIs[T]], value: object) -> T | None:
    if value is None or holds(value):
        return value
    raise TypeError(f"unexpected field value of type {type(value).__name__}")


type FieldTable = Mapping[tuple[Kind, str], FieldOperations]


def checked_operations(table: FieldTable) -> FieldTable:
    """*table*, or TypeError for a field not bound at its operations' level alone."""
    for (kind, name), entry in table.items():
        registries = BY_KIND[kind]
        on_resource = any(b.field == name for b in registries.resource)
        on_segment = any(b.field == name for b in registries.segment)
        if (on_resource, on_segment) != (not entry.on_segment, entry.on_segment):
            level = "segment" if entry.on_segment else "resource"
            raise TypeError(f"{kind} {name} is not bound on the {level} alone")
    return table
