"""Flatten a user-model value to its leaves by field path."""

import functools
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import (
    Annotated,
    TypeAliasType,
    TypeIs,
    cast,
    get_args,
    get_origin,
)

from pydantic import BaseModel
from pydantic.fields import FieldInfo

from pyvelo.core.fields import is_union
from pyvelo.core.json import ABSENT, Json, Value, is_dict, is_list
from pyvelo.manage.ownership import (
    Atomic,
    CreateOnly,
    Granular,
    KeyedMap,
    Ordered,
    Set,
    Shape,
    Tagged,
    is_shape,
    owned_when_stated,
)

type FieldPath = tuple[str, ...]

_DIGITS = re.compile(r"[0-9]+")
_BARE_SEGMENT = re.compile(rf"[A-Za-z_][A-Za-z0-9_-]*|{_DIGITS.pattern}")
_DECODER = json.JSONDecoder()


type Leaves = Mapping[FieldPath, Json]
"""The value at each path of a flat resource."""


@dataclass(frozen=True)
class Flat:
    """The leaves of a value by field path, and the paths fixed after creation."""

    leaves: Leaves
    fixed: frozenset[FieldPath]
    left: frozenset[FieldPath] = frozenset()
    """Paths the files leave out where the VCO's value is kept, not compared."""


def starts_with(path: FieldPath, prefix: FieldPath) -> bool:
    """Whether *path* is *prefix* or lies under it."""
    return path[: len(prefix)] == prefix


def entry_of(path: FieldPath, within_map: FieldPath) -> str | None:
    """The key of the map at *within_map* that *path* lies under, if it does."""
    inside = starts_with(path, within_map) and len(path) > len(within_map)
    return path[len(within_map)] if inside else None


def overlaps(path: FieldPath, other: FieldPath) -> bool:
    """Whether one of *path* and *other* is or lies under the other."""
    return starts_with(path, other) or starts_with(other, path)


def within(path: FieldPath, fields: Iterable[FieldPath]) -> bool:
    """Whether *path* is or lies under any of *fields*."""
    return any(starts_with(path, f) for f in fields)


def under(leaves: Leaves, fields: Iterable[FieldPath]) -> dict[FieldPath, Json]:
    """The *leaves* under any of *fields*."""
    fields = tuple(fields)
    return {p: v for p, v in leaves.items() if within(p, fields)}


def name_order(name: str) -> tuple[int, int, str]:
    """A sort key for names and parts of paths: digits as numbers, then text."""
    if not _DIGITS.fullmatch(name):
        return 1, 0, name
    # int() refuses very long digits; the name itself keeps 010 and 10 apart.
    number = name.lstrip("0")
    return 0, len(number), number + name


def path_order(path: FieldPath) -> tuple[tuple[int, int, str], ...]:
    """A sort key for paths that puts `vlans.2` before `vlans.10`."""
    return tuple(map(name_order, path))


def in_path_order[V](values: Mapping[FieldPath, V]) -> list[tuple[FieldPath, V]]:
    """The entries of *values*, sorted by path."""
    return sorted(values.items(), key=lambda entry: path_order(entry[0]))


def flatten(value: BaseModel) -> Flat:
    """The leaves of *value*, each exactly as Pydantic dumps it to JSON."""
    walk = _Walk()
    walk.model(type(value), cast("Json", value.model_dump(mode="json")), ())
    return Flat(walk.leaves, frozenset(walk.fixed), frozenset(walk.left))


def render_path(path: FieldPath) -> str:
    """*path* as text: `segments["Global Segment"].vpn.hubs`."""
    parts: list[str] = []
    for segment in path:
        if _BARE_SEGMENT.fullmatch(segment):
            parts.append(f".{segment}" if parts else segment)
        else:
            parts.append(f"[{json.dumps(segment, ensure_ascii=False)}]")
    return "".join(parts)


def render_value(value: Value) -> str:
    """*value* as compact JSON, or absent."""
    if value is ABSENT:
        return "absent"
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def render_bare(value: Value) -> str:
    """*value* for a person to read: a string bare, anything else as JSON."""
    return value if isinstance(value, str) else render_value(value)


def parse_path(text: str) -> FieldPath:
    """The field path that `render_path` writes as *text*."""
    segments: list[str] = []
    at = 0
    while at < len(text):
        if text[at] == "[":
            segment, at = _quoted(text, at + 1)
            if not text.startswith("]", at):
                raise _malformed(text)
            at += 1
        else:
            if segments:
                if text[at] != ".":
                    raise _malformed(text)
                at += 1
            match = _BARE_SEGMENT.match(text, at)
            if match is None:
                raise _malformed(text)
            segment, at = match.group(), match.end()
        segments.append(segment)
    return tuple(segments)


def _quoted(text: str, at: int) -> tuple[str, int]:
    try:
        segment, end = cast("tuple[object, int]", _DECODER.raw_decode(text, at))
    except json.JSONDecodeError:
        raise _malformed(text) from None
    if not isinstance(segment, str):
        raise _malformed(text)
    return segment, end


def _malformed(text: str) -> ValueError:
    return ValueError(f"not a field path: {text!r}")


@dataclass
class _Walk:
    leaves: dict[FieldPath, Json] = field(default_factory=dict[FieldPath, Json])
    fixed: set[FieldPath] = field(default_factory=set[FieldPath])
    left: set[FieldPath] = field(default_factory=set[FieldPath])

    def model(self, model: type[BaseModel], value: Json, path: FieldPath) -> None:
        fields = value if is_dict(value) else {}
        before = len(self.leaves)
        for name, info in model.model_fields.items():
            self.value(
                info.annotation, tuple(info.metadata), fields.get(name), (*path, name)
            )
        if len(self.leaves) == before:
            self.leaves[path] = {}

    def value(
        self,
        annotation: object,
        metadata: tuple[object, ...],
        value: Json,
        path: FieldPath,
    ) -> None:
        core, shape = shape_of(annotation, metadata)
        if isinstance(shape, CreateOnly):
            self.fixed.add(path)
        if value is None:
            _, marks = marked(annotation, metadata)
            if owned_when_stated(marks):
                self.left.add(path)
            return
        if (model := _model_of(core, shape, value)) is not None:
            self.model(model, value, path)
            return
        match shape:
            case KeyedMap() if is_dict(value):
                for key, item in value.items():
                    self.value(item_type(core), (), item, (*path, key))
            case Set() if is_list(value):
                self.leaves.update({(*path, str(member)): True for member in value})
            case Ordered(key=key) if is_list(value) and value:
                keyed = [(item[key], item) for item in value if is_dict(item)]
                self.leaves[path] = [k for k, _ in keyed]
                self.leaves.update({(*path, str(k)): item for k, item in keyed})
            case Ordered():
                pass
            case _:
                self.leaves[path] = value


def _model_of(core: object, shape: Shape, value: Json) -> type[BaseModel] | None:
    match shape:
        case Granular() if is_model(core):
            return core
        case Tagged(key=key) if is_dict(value):
            return tagged_member(core, key, value.get(key))
        case _:
            return None


def marked(
    annotation: object, metadata: Iterable[object] = ()
) -> tuple[object, tuple[object, ...]]:
    """*annotation* unwrapped, and *metadata* followed by the markers inside it."""
    core, found = unwrap(annotation)
    return core, (*metadata, *found)


def is_model(core: object) -> TypeIs[type[BaseModel]]:
    """Whether *core* is a Pydantic model class."""
    return isinstance(core, type) and issubclass(core, BaseModel)


def tagged_member(core: object, key: str, tag: object) -> type[BaseModel] | None:
    """The model of union *core* whose field *key* takes *tag*, if one does."""
    return next(
        (
            member
            for member in get_args(core)
            if is_model(member) and tag in get_args(member.model_fields[key].annotation)
        ),
        None,
    )


def tagged_field(core: object, name: str) -> FieldInfo | None:
    """Field *name* of the first model of union *core* that has one, if any does."""
    return next(
        (
            member.model_fields[name]
            for member in get_args(core)
            if is_model(member) and name in member.model_fields
        ),
        None,
    )


def shape_of(
    annotation: object, metadata: Iterable[object] = ()
) -> tuple[object, Shape]:
    """*annotation* unwrapped, and the shape its markers or its type give it."""
    core, marks = marked(annotation, metadata)
    for mark in marks:
        if is_shape(mark):
            return core, mark
    return core, _default(core)


def item_type(core: object) -> object:
    """What a map's values or a list's items are annotated as, else object."""
    args = get_args(core)
    if get_origin(core) is tuple and args:
        return args[0]
    return args[-1] if args else object


def key_type(core: object) -> object:
    """What the keys of a map annotated *core* are annotated as, else object."""
    args = get_args(core)
    return args[0] if get_origin(core) is dict and args else object


@functools.cache
def unwrap(annotation: object) -> tuple[object, tuple[object, ...]]:
    """*annotation* without aliases, Annotated and None, and the markers found."""
    metadata: list[object] = []
    while True:
        origin = get_origin(annotation)
        args = get_args(annotation)
        if isinstance(annotation, TypeAliasType):
            annotation = annotation.__value__
        elif isinstance(origin, TypeAliasType):
            annotation = cast("object", origin.__value__[args])
        elif origin is Annotated:
            metadata.extend(cast("tuple[object, ...]", annotation.__metadata__))  # pyright: ignore[reportAttributeAccessIssue, reportUnknownMemberType]
            annotation = args[0]
        elif is_union(annotation) and type(None) in args:
            rest = [a for a in args if a is not type(None)]
            if len(rest) != 1:
                return annotation, tuple(metadata)
            annotation = rest[0]
        else:
            return annotation, tuple(metadata)


def _default(core: object) -> Shape:
    if is_model(core):
        return Granular()
    if get_origin(core) is dict or core is dict:
        return KeyedMap()
    return Atomic()
