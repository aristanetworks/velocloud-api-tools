"""Identity fields shared by raw enterprise listings."""

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from uuid import UUID

from pyvelo.core.json import Json, is_dict, whole


@dataclass(frozen=True, slots=True)
class Entry:
    """A named native record before kind-specific registration."""

    name: str = field(repr=False)
    number: int
    row: dict[str, Json] = field(repr=False)
    logical: UUID | None

    def logical_id(self) -> UUID:
        """Require the second native key for kinds indexed by UUID."""
        if self.logical is None:
            raise ValueError("Missing logical ID")
        return self.logical


def entries(rows: Iterable[Json]) -> Iterator[Entry]:
    """Validate every supplied native key, allowing repeated display names."""
    ids: set[int] = set()
    logical_ids: set[UUID] = set()
    for row in rows:
        if not is_dict(row):
            raise ValueError("Invalid listing row")
        name, number = row.get("name"), whole(row.get("id"))
        if (
            not isinstance(name, str)
            or not name
            or number is None
            or number < 1
            or number in ids
        ):
            raise ValueError("Invalid name or duplicate or missing ID")
        ids.add(number)
        value = row.get("logicalId")
        logical = UUID(value) if isinstance(value, str) else None
        if value is not None:
            if logical is None:
                raise ValueError("Invalid logical ID")
            if logical in logical_ids:
                raise ValueError("Duplicate logical ID")
            logical_ids.add(logical)
        yield Entry(name, number, row, logical)
