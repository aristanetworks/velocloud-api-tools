"""Reading a field path against the user model: what each segment names."""

import contextlib
import json
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel

from pyvelo.core.json import Absent, Json, Value, is_dict
from pyvelo.manage.flatten import (
    FieldPath,
    is_model,
    item_type,
    marked,
    render_path,
    shape_of,
    tagged_field,
)
from pyvelo.manage.model.common import SortedEntries
from pyvelo.manage.ownership import (
    Atomic,
    Granular,
    KeyedMap,
    Ordered,
    Set,
    Shape,
    Tagged,
)

type Role = Literal["field", "entry", "member", "item"]


@dataclass(frozen=True)
class PathStep:
    """One segment of a field path and what it names in the model."""

    segment: str
    role: Role
    """A model field, a keyed-map entry, a set member, or an ordered-list item."""
    shape: Shape
    """The shape of the node the segment names; members and items are whole."""
    core: object
    """What that node is annotated as, less its markers."""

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
    return tuple(_steps(model, path))


def is_tag(steps: Sequence[PathStep]) -> bool:
    """Whether *steps* end at the field that tells the models of a union apart."""
    if len(steps) < 2:  # noqa: PLR2004 (a tag and the value that holds it)
        return False
    holder = steps[-2].shape
    return isinstance(holder, Tagged) and holder.key == steps[-1].segment


def retagged(model: type[BaseModel], paths: Iterable[FieldPath]) -> list[FieldPath]:
    """Each union value whose tag is at one of *paths*."""
    return [path[:-1] for path in paths if is_tag(known_steps(model, path))]


def known_steps(model: type[BaseModel], path: FieldPath) -> tuple[PathStep, ...]:
    """The steps of *path* in *model*, up to any part below a value written whole."""
    steps: list[PathStep] = []
    with contextlib.suppress(PathRefused):
        steps.extend(_steps(model, path))
    return tuple(steps)


def without_tags(model: type[BaseModel], path: FieldPath) -> FieldPath:
    """*path* less the tag Pydantic adds after each union value it validates."""
    for end, step in enumerate(known_steps(model, path), 1):
        tagged = isinstance(step.shape, Tagged) and end < len(path)
        if tagged and tagged_field(step.core, path[end]) is None:
            return without_tags(model, (*path[:end], *path[end + 1 :]))
    return path


def item_model(steps: Sequence[PathStep]) -> type[BaseModel] | None:
    """The model of the list item *steps* lead to, if they lead to one."""
    if not steps or steps[-1].role != "item":
        return None
    core = steps[-1].core
    return core if is_model(core) else None


def setting_text(model: type[BaseModel], path: FieldPath) -> str:
    """*path* with each entry in brackets: bgp.neighbors["192.0.2.1"].remote_as."""
    steps = known_steps(model, path)
    text = "".join(
        f".{name}"
        if n >= len(steps) or steps[n].role == "field"
        else f"[{json.dumps(name, ensure_ascii=False)}]"
        for n, name in enumerate(path)
    )
    return text.removeprefix(".")


def is_ordered(model: type[BaseModel], path: FieldPath) -> bool:
    """Whether *path* in *model* is a list of named items whose order counts."""
    steps = known_steps(model, path)
    return len(steps) == len(path) > 0 and isinstance(steps[-1].shape, Ordered)


def is_member(model: type[BaseModel], path: FieldPath) -> bool:
    """Whether *path* in *model* is a member of a list whose order does not count."""
    steps = known_steps(model, path)
    return len(steps) == len(path) > 0 and steps[-1].role == "member"


def is_unordered(annotation: object, metadata: Iterable[object] = ()) -> bool:
    """Whether what is annotated *annotation* is a list whose order does not count."""
    _, marks = marked(annotation, metadata)
    return any(isinstance(mark, SortedEntries) for mark in marks)


def _steps(model: type[BaseModel], path: FieldPath) -> Iterator[PathStep]:
    core: object = model
    shape: Shape = Granular()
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
        yield PathStep(segment, role, shape, core)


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
