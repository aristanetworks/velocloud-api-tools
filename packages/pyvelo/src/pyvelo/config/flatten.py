"""Flatten a user-model value to its leaves by field path."""

import json
import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from functools import cache
from typing import (
    Annotated,
    TypeAliasType,
    cast,
    get_args,
    get_origin,
)

from pydantic import BaseModel

from pyvelo.config.ownership import (
    Atomic,
    CreateOnly,
    Granular,
    KeyedMap,
    Ordered,
    OwnedWhenStated,
    Set,
    Shape,
)
from pyvelo.core.fields import is_union
from pyvelo.core.json import ABSENT, Json, Value, is_dict, is_list

type FieldPath = tuple[str, ...]
type PathPattern = tuple[str | None, ...]

_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_DECODER = json.JSONDecoder()


@dataclass(frozen=True)
class Flat:
    """The leaves of a value by field path, and the paths fixed after creation."""

    leaves: Mapping[FieldPath, Json]
    fixed: frozenset[FieldPath]
    left: frozenset[FieldPath] = frozenset()
    """Paths the files leave out where the VCO's value is kept, not compared."""


def starts_with(path: FieldPath, prefix: FieldPath) -> bool:
    """Whether *path* is *prefix* or lies under it."""
    return path[: len(prefix)] == prefix


def within(path: FieldPath, fields: Iterable[FieldPath]) -> bool:
    """Whether *path* is or lies under any of *fields*."""
    return any(starts_with(path, f) for f in fields)


def under(
    leaves: Mapping[FieldPath, Json], fields: Iterable[FieldPath]
) -> dict[FieldPath, Json]:
    """The *leaves* under any of *fields*."""
    fields = tuple(fields)
    return {p: v for p, v in leaves.items() if within(p, fields)}


def flatten(value: BaseModel) -> Flat:
    """The leaves of *value*, each exactly as Pydantic dumps it to JSON."""
    walk = _Walk()
    walk.model(type(value), cast("Json", value.model_dump(mode="json")), ())
    return Flat(walk.leaves, frozenset(walk.fixed), frozenset(walk.left))


def render_path(path: FieldPath) -> str:
    """*path* as text: `segments["Global Segment"].vpn.hubs`."""
    parts: list[str] = []
    for segment in path:
        if _IDENTIFIER.fullmatch(segment):
            parts.append(f".{segment}" if parts else segment)
        else:
            parts.append(f"[{json.dumps(segment, ensure_ascii=False)}]")
    return "".join(parts)


def render_value(value: Value) -> str:
    """*value* as compact JSON, or absent."""
    if value is ABSENT:
        return "absent"
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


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
            match = _IDENTIFIER.match(text, at)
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
            if _owned_when_stated(marks):
                self.left.add(path)
            return
        match shape:
            case Granular() if isinstance(core, type) and issubclass(core, BaseModel):
                self.model(core, value, path)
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


def marked(
    annotation: object, metadata: Iterable[object] = ()
) -> tuple[object, tuple[object, ...]]:
    """*annotation* unwrapped, and *metadata* followed by the markers inside it."""
    core, found = unwrap(annotation)
    return core, (*metadata, *found)


def owned_when_stated(model: type[BaseModel], field: str) -> bool:
    """Whether *model*'s *field* carries `OwnedWhenStated`."""
    info = model.model_fields[field]
    return _owned_when_stated(marked(info.annotation, info.metadata)[1])


def _owned_when_stated(marks: Iterable[object]) -> bool:
    return any(isinstance(mark, OwnedWhenStated) for mark in marks)


@cache
def owned_when_stated_paths(model: type[BaseModel]) -> tuple[PathPattern, ...]:
    """The `OwnedWhenStated` field paths in *model*; None stands for any map key."""
    return tuple(_owned_paths(model))


def _owned_paths(model: type[BaseModel]) -> Iterator[PathPattern]:
    for name, info in model.model_fields.items():
        if owned_when_stated(model, name):
            yield (name,)
        core, shape = shape_of(info.annotation, info.metadata)
        match shape:
            case Granular() if isinstance(core, type) and issubclass(core, BaseModel):
                yield from ((name, *p) for p in owned_when_stated_paths(core))
            case KeyedMap():
                item, _ = unwrap(item_type(core))
                if isinstance(item, type) and issubclass(item, BaseModel):
                    yield from ((name, None, *p) for p in owned_when_stated_paths(item))
            case _:
                pass


def shape_of(
    annotation: object, metadata: Iterable[object] = ()
) -> tuple[object, Shape]:
    """*annotation* unwrapped, and the shape its markers or its type give it."""
    core, marks = marked(annotation, metadata)
    for mark in marks:
        if isinstance(mark, Granular | Atomic | KeyedMap | Set | Ordered | CreateOnly):
            return core, mark
    return core, _default(core)


def item_type(core: object) -> object:
    """What a map's values or a list's items are annotated as, else object."""
    args = get_args(core)
    if get_origin(core) is tuple and args:
        return args[0]
    return args[-1] if args else object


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
    if isinstance(core, type) and issubclass(core, BaseModel):
        return Granular()
    if get_origin(core) is dict or core is dict:
        return KeyedMap()
    return Atomic()
