"""Where a binding's field lives in a resource.

Location: a binding field's place, a field of the resource or one field of a named
    segment (`segments.<name>.<field>`); its path is the field path to it.
"""

from dataclasses import dataclass
from typing import Self

from pyvelo.manage.flatten import FieldPath


@dataclass(frozen=True)
class Location:
    """A binding field: *name* on the resource, or on segment *segment*."""

    name: str
    segment: str | None = None

    @property
    def path(self) -> FieldPath:
        """The field path to this binding field."""
        if self.segment is None:
            return (self.name,)
        return ("segments", self.segment, self.name)

    @classmethod
    def of(cls, path: FieldPath) -> Self | None:
        """The binding field *path* lies under; None for none or a whole segment."""
        match path:
            case ("segments", segment, name, *_):
                return cls(name, segment)
            case ("segments", *_) | ():
                return None
            case _:
                return cls(path[0])
