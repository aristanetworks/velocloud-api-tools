"""Field operations: the operations a change of one binding field's value needs."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol, TypeIs

from pyvelo.config.model import ResourceKey
from pyvelo.config.operations import Outcomes


class FieldOperations(Protocol):
    """The operations a change of one binding field needs, from its two values."""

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
