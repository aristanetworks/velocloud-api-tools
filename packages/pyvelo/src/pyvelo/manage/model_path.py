"""Reading a field path against the user model: what each segment names."""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel

from pyvelo.manage.flatten import (
    FieldPath,
    is_model,
    item_type,
    render_path,
    shape_of,
    tagged_field,
)
from pyvelo.manage.ownership import (
    Atomic,
    Granular,
    KeyedMap,
    Ordered,
    Set,
    Shape,
    Tagged,
)
from pyvelo.core.json import Absent, Json, Value, is_dict

type Role = Literal["field", "entry", "member", "item"]


@dataclass(frozen=True)
class PathStep:
    """One segment of a field path and what it names in the model."""

    segment: str
    role: Role
    """A model field, a keyed-map entry, a set member, or an ordered-list item."""
    shape: Shape
    """The shape of the node the segment names; members and items are whole."""

    @property
    def empty(self) -> Json:
        """A new empty node of this step's shape: a mapping or a list."""
        return {} if isinstance(self.shape, Granular | Tagged | KeyedMap) else []


class PathRefused(ValueError):  # noqa: N818 (a refusal, not a failure)
    """An edit at a field path that the model or the document does not allow."""

    path: FieldPath
    reason: str

    def __init__(self, path: FieldPath, reason: str) -> None:
        """Name *path* and the reason."""
        super().__init__(f"{render_path(path)}: {reason}")
        self.path = path
        self.reason = reason


def model_steps(model: type[BaseModel], path: FieldPath) -> tuple[PathStep, ...]:
    """What each segment of *path* names, read from *model*'s fields and shapes."""
    if not path:
        raise PathRefused(path, "the path is empty")
    core: object = model
    shape: Shape = Granular()
    steps: list[PathStep] = []
    for segment in path:
        role: Role
        match shape:
            case Granular() if is_model(core):
                info = core.model_fields.get(segment)
                if info is None:
                    raise PathRefused(path, f"{core.__name__} has no field {segment!r}")
                core, shape = shape_of(info.annotation, info.metadata)
                role = "field"
            case Tagged():
                info = tagged_field(core, segment)
                if info is None:
                    raise PathRefused(
                        path, f"none of its kinds has a field {segment!r}"
                    )
                core, shape = shape_of(info.annotation, info.metadata)
                role = "field"
            case KeyedMap():
                core, shape = shape_of(item_type(core))
                role = "entry"
            case Set():
                core, shape, role = str, Atomic(), "member"
            case Ordered():
                core, shape, role = item_type(core), Atomic(), "item"
            case _:
                raise PathRefused(path, "it lies under a value written whole")
        steps.append(PathStep(segment, role, shape))
    return tuple(steps)


def is_order(steps: Sequence[PathStep], value: Value) -> bool:
    """Whether an edit of *value* at *steps* sets an ordered list's order."""
    return isinstance(steps[-1].shape, Ordered) and not isinstance(value, Absent)


def item_key(item: object, owner: Shape) -> str:
    """What names a list item: an ordered list item's key, a set member itself."""
    if is_dict(item):
        return str(item.get(owner.key)) if isinstance(owner, Ordered) else ""
    return str(item)


def item_keys(items: Iterable[object], owner: Shape) -> list[str]:
    """The name of each item of a list whose shape is *owner*."""
    return [item_key(item, owner) for item in items]
