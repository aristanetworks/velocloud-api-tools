"""Reading a field path against the user model: what each segment names."""

import contextlib
import functools
import json
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from typing import Literal, get_args

from pydantic import BaseModel, Tag

from pyvelo.core.fields import is_union
from pyvelo.core.json import Absent, Json, Value, is_dict
from pyvelo.manage.flatten import (
    FieldPath,
    is_model,
    item_type,
    key_type,
    marked,
    name_order,
    render_path,
    shape_of,
    tagged_field,
    tagged_member,
    unwrap,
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
    written: str | int
    """The segment as a new entry of a YAML file has it: a VLAN ID is a number."""

    @property
    def empty(self) -> Json:
        """A new empty node of this step's shape: a mapping or a list."""
        return {} if isinstance(self.shape, Granular | Tagged | KeyedMap) else []

    def is_after(self, member: str) -> bool:
        """Whether this member of a set comes after *member*: numbers go by value."""
        if isinstance(self.written, int):
            return name_order(self.segment) > name_order(member)
        return self.segment > member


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


def needy_entries(
    model: type[BaseModel], path: FieldPath
) -> Iterator[tuple[FieldPath, frozenset[str]]]:
    """Each map entry above *path* that cannot be empty, with its required fields."""
    for end, step in enumerate(known_steps(model, path)[: len(path) - 1], 1):
        if step.role == "entry" and is_model(step.core):
            fields = step.core.model_fields.items()
            if needed := frozenset(name for name, f in fields if f.is_required()):
                yield path[:end], needed


def _below(annotation: object, part: str) -> object:
    """What *part* of a value annotated *annotation* is annotated as, else object."""
    core, _ = unwrap(annotation)
    if is_model(core):
        info = core.model_fields.get(part)
    elif is_union(core):
        info = tagged_field(core, part)
    else:
        return item_type(core)
    return object if info is None else info.annotation


def annotation_at(annotation: object, path: FieldPath) -> object:
    """What the value at *path* of one annotated *annotation* is annotated as."""
    return functools.reduce(_below, path, annotation)


def _member_tagged(annotation: object, tag: str) -> object | None:
    """The member of a union annotated *annotation* that *tag* names, if one does."""
    core, _ = unwrap(annotation)
    if not is_union(core):
        return None
    members = [unwrap(member) for member in get_args(core)]
    if named := [kind for kind, marks in members if Tag(tag) in marks]:
        return named[0]
    # The field that tells the members apart is one that all of them have.
    fields = [
        set(kind.model_fields) if is_model(kind) else set() for kind, _ in members
    ]
    found = (tagged_member(core, key, tag) for key in sorted(set.intersection(*fields)))
    return next((member for member in found if member is not None), None)


def without_tags(annotation: object, path: FieldPath) -> FieldPath:
    """*path*, a Pydantic error's in a value annotated *annotation*, as a file has it.

    Pydantic adds the tag of a union's member after each union value, and [key] after
    a key it refuses.
    """
    if path[-1:] == ("[key]",):
        path = path[:-1]
    kept: list[str] = []
    for part in path:
        if (member := _member_tagged(annotation, part)) is not None:
            annotation = member
            continue
        kept.append(part)
        annotation = _below(annotation, part)
    return tuple(kept)


def _written(annotation: object, text: str) -> str | int:
    number = unwrap(annotation)[0] is int and text.isdecimal()
    return int(text) if number else text


def written_key(annotation: object, name: str) -> str | int:
    """How a YAML file writes key *name* of a map annotated *annotation*."""
    return _written(key_type(unwrap(annotation)[0]), name)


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
        else f"[{json.dumps(steps[n].written, ensure_ascii=False)}]"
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
        written: str | int = segment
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
                written = written_key(core, segment)
                core, shape = shape_of(item_type(core))
                role = "entry"
            case Set():
                written = _written(item_type(core), segment)
                core, shape, role = str, Atomic(), "member"
            case Ordered():
                core, shape, role = item_type(core), Atomic(), "item"
            case _:
                raise PathRefused(path, "it lies under a value written whole")
        yield PathStep(segment, role, shape, core, written)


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
