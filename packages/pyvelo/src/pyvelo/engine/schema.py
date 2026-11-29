import dataclasses
import functools
from collections.abc import Callable
from dataclasses import dataclass
from types import NoneType
from typing import (
    Annotated,
    Any,
    Literal,
    NamedTuple,
    NewType,
    TypeAliasType,
    TypeIs,
    get_args,
    get_origin,
)

from pydantic import MISSING, BaseModel, Discriminator, RootModel
from pydantic.alias_generators import to_camel
from pydantic.fields import FieldInfo

from pyvelo.client.models import enterprise
from pyvelo.client.models.configuration import (
    ControlPlaneData,
    DeviceSettingsData,
    FirewallData,
    ImageUpdateData,
    ManagementPlaneData,
    QosData,
    WanData,
)
from pyvelo.core import (
    VcoModel,
    discriminator_of,
    field_kind,
    get_key_spec,
    kind_reader,
    list_kind,
    union_members,
    unwrap_annotated,
    wire_name,
)
from pyvelo.engine.annotations import Annotation, Json


class SchemaError(TypeError):
    pass


@dataclass(frozen=True, slots=True)
class Keyed:
    key: tuple[str, ...]
    alt: str | None = None
    label: str | None = None
    fold_case: bool = False


@dataclass(frozen=True, slots=True)
class Positional:
    declared: bool = True


@dataclass(frozen=True, slots=True)
class ByValue:
    pass


@dataclass(frozen=True, slots=True)
class Whole:
    pass


type Identity = Keyed | Positional | ByValue | Whole
type Node = Scalar | Opaque | List | Tuple | Map | Union | Object


@dataclass(frozen=True, slots=True)
class Scalar:
    types: tuple[object, ...]


@dataclass(frozen=True, slots=True)
class Opaque:
    pass


@dataclass(frozen=True, slots=True)
class List:
    item: Node
    identity: Identity
    item_nullable: bool = False


@dataclass(frozen=True, slots=True)
class Tuple:
    items: tuple[Node, ...]


@dataclass(frozen=True, slots=True)
class Map:
    key: Scalar
    value: Node
    value_nullable: bool = False


@dataclass(frozen=True, slots=True)
class Tag:
    field: str | None
    read: Callable[[Json], int | None] = dataclasses.field(compare=False)


@dataclass(frozen=True, slots=True)
class Union:
    variants: tuple[Node, ...]
    tag: Tag | None


@dataclass(frozen=True, slots=True)
class Field:
    attr: str
    wire: str
    keys: tuple[str, ...]
    node: Node
    required: bool
    nullable: bool
    annotations: tuple[Annotation, ...]

    def annotation[A](self, kind: type[A]) -> A | None:
        return next((a for a in self.annotations if isinstance(a, kind)), None)


@dataclass(frozen=True, slots=True)
class Group:
    name: str
    anchor: str
    members: tuple[str, ...]


@dataclass(frozen=True)
class Object:
    cls: type[BaseModel]

    @functools.cached_property
    def fields(self) -> tuple[Field, ...]:
        return tuple(
            _read_field(self.cls, attr, fi)
            for attr, fi in self.cls.model_fields.items()
        )

    @functools.cached_property
    def groups(self) -> tuple[Group, ...]:
        return ()

    @functools.cached_property
    def _by_attr(self) -> dict[str, Field]:
        return {f.attr: f for f in self.fields}

    @functools.cached_property
    def _by_key(self) -> dict[str, Field]:
        found: dict[str, Field] = {}
        for f in self.fields:
            for key in f.keys:
                _ = found.setdefault(key, f)
        return found

    def field(self, attr: str) -> Field:
        return self._by_attr[attr]

    def by_key(self, key: str) -> Field | None:
        return self._by_key.get(key)


@functools.cache
def schema_of(cls: type[BaseModel]) -> Object:
    origin = cls.__pydantic_generic_metadata__["origin"]
    return Object(cls) if origin is None else schema_of(origin)


_LIST_IDENTITIES: dict[str, Identity] = {
    "positional": Positional(),
    "undeclared": Positional(declared=False),
    "value": ByValue(),
    "untyped": Whole(),
}


class _Read(NamedTuple):
    node: Node
    nullable: bool
    missing: bool


def _read_field(cls: type[BaseModel], attr: str, fi: FieldInfo) -> Field:
    where = f"{cls.__module__}.{cls.__qualname__}.{attr}"
    if not _is_model(cls):
        raise SchemaError(f"{where}: not a VcoModel")
    read = _read(_with_field_discriminator(fi), where, _field_identity(fi))
    keys = dict.fromkeys(
        key
        for key in (
            attr,
            fi.serialization_alias,
            fi.validation_alias,
            to_camel(attr),
        )
        if isinstance(key, str) and key
    )
    return Field(
        attr=attr,
        wire=wire_name(cls, attr),
        keys=tuple(keys),
        node=read.node,
        required=fi.is_required() and not read.missing,
        nullable=read.nullable,
        annotations=(),
    )


def _with_field_discriminator(fi: FieldInfo) -> object:
    tp = field_kind(fi).inner_type
    declared = (fi.discriminator, *fi.metadata)
    found = next((m for m in declared if isinstance(m, str | Discriminator)), None)
    if found is None or discriminator_of(tp) is not None:
        return tp
    return Annotated[
        tp, found if isinstance(found, Discriminator) else Discriminator(found)
    ]


def _field_identity(fi: FieldInfo) -> Identity | None:
    kind = list_kind(fi)
    if kind == "keyed":
        spec = get_key_spec(fi)
        return (
            None
            if spec is None
            else Keyed(spec.paths, spec.alt, spec.label, spec.fold_case)
        )
    return _LIST_IDENTITIES.get(kind) if kind is not None else None


def _strip(tp: object, where: str) -> object:
    while True:
        inner = unwrap_annotated(tp)
        if isinstance(inner, NewType):
            inner = inner.__supertype__
        elif isinstance(inner, TypeAliasType):
            if inner.__type_params__:
                raise SchemaError(f"{where}: generic alias {inner!r}")
            inner = inner.__value__
        elif isinstance(get_origin(inner), TypeAliasType):
            raise SchemaError(f"{where}: generic alias {inner!r}")
        elif isinstance(inner, type) and issubclass(inner, RootModel):
            inner = inner.model_fields["root"].annotation
        if inner is tp:
            return tp
        tp = inner


def _is_union(tp: object) -> bool:
    return union_members(tp) != (tp,)


class _Split(NamedTuple):
    others: list[object]
    nullable: bool
    missing: bool


def _split(tp: object, where: str) -> _Split:
    others: list[object] = []
    nullable = missing = False
    for member in union_members(_strip(tp, where)):
        stripped = _strip(member, where)
        if stripped is NoneType:
            nullable = True
        elif stripped is MISSING:
            missing = True
        elif _is_union(stripped) and discriminator_of(member) is None:
            inner = _split(stripped, where)
            others.extend(inner.others)
            nullable = nullable or inner.nullable
            missing = missing or inner.missing
        else:
            others.append(member)
    return _Split(others, nullable, missing)


def _read(tp: object, where: str, identity: Identity | None = None) -> _Read:
    others, nullable, missing = _split(tp, where)
    if not others:
        if nullable:
            return _Read(Scalar(()), nullable=True, missing=missing)
        raise SchemaError(f"{where}: {tp!r} holds no value")
    if len(others) == 1:
        if _is_union(_strip(others[0], where)):
            inner = _read(others[0], where, identity)
            return _Read(
                inner.node, nullable or inner.nullable, missing or inner.missing
            )
        return _Read(_read_one(others[0], where, identity), nullable, missing)
    stripped = [_strip(other, where) for other in others]
    if all(_is_scalar(s) for s in stripped):
        return _Read(Scalar(tuple(stripped)), nullable, missing)
    variants = tuple(_read_one(other, where, None) for other in others)
    return _Read(Union(variants, _tag_of(tp, variants)), nullable, missing)


def _is_model(tp: object) -> TypeIs[type[VcoModel]]:
    return isinstance(tp, type) and issubclass(tp, VcoModel)


def _is_scalar(tp: object) -> bool:
    if get_origin(tp) is Literal:
        return True
    return (
        isinstance(tp, type)
        and tp not in (object, list, dict, tuple)
        and not issubclass(tp, BaseModel)
    )


def _is_opaque(tp: object) -> bool:
    return tp is Any or tp is object or tp is list or tp is dict or tp is tuple


def _read_one(tp: object, where: str, identity: Identity | None) -> Node:
    tp = _strip(tp, where)
    origin = get_origin(tp)
    args = get_args(tp)
    if _is_opaque(tp):
        return Opaque()
    if _is_model(tp):
        return schema_of(tp)
    if origin is list or (origin is tuple and len(args) == 2 and args[1] is Ellipsis):  # noqa: PLR2004
        return _read_list(args[0], where, identity)
    if origin is tuple:
        return _read_tuple(args, where)
    if origin is dict:
        return _read_map(args, where)
    if _is_scalar(tp):
        return Scalar((tp,))
    raise SchemaError(f"{where}: unhandled annotation {tp!r}")


def _read_list(item_type: object, where: str, identity: Identity | None) -> List:
    item = _read(item_type, where)
    if isinstance(item.node, Opaque):
        return List(item.node, Whole(), item.nullable)
    return List(item.node, identity or _nested_identity(item.node), item.nullable)


def _read_tuple(args: tuple[object, ...], where: str) -> Node:
    if not args:
        return Opaque()
    items: list[Node] = []
    for arg in args:
        item = _read(arg, where)
        if item.nullable:
            raise SchemaError(f"{where}: a nullable tuple item {arg!r}")
        items.append(item.node)
    return Tuple(tuple(items))


def _read_map(args: tuple[object, ...], where: str) -> Node:
    if not args:
        return Opaque()
    key_type, value_type = args
    key = _read(key_type, where).node
    if not isinstance(key, Scalar):
        raise SchemaError(f"{where}: a map key that is not a scalar {key_type!r}")
    value_stripped = _strip(value_type, where)
    if value_stripped is Any or value_stripped is object:
        return Opaque()
    value = _read(value_type, where)
    return Map(key, value.node, value.nullable)


def _nested_identity(item: Node) -> Identity:
    if isinstance(item, Object) or (
        isinstance(item, Union) and all(isinstance(v, Object) for v in item.variants)
    ):
        return Positional(declared=False)
    if isinstance(item, Scalar) and all(t is str or t is int for t in item.types):
        return ByValue()
    return Whole()


def _tag_of(tp: object, variants: tuple[Node, ...]) -> Tag | None:
    models = tuple(
        v.cls for v in variants if isinstance(v, Object) and _is_model(v.cls)
    )
    reader = kind_reader(tp, models)
    if reader is None:
        return None
    index = {v.cls: n for n, v in enumerate(variants) if isinstance(v, Object)}
    discriminator = discriminator_of(tp)

    def read(value: Json) -> int | None:
        found = reader(value)
        return None if found is None else index.get(found)

    return Tag(discriminator if isinstance(discriminator, str) else None, read)


def _enterprise_models() -> tuple[type[BaseModel], ...]:
    named = (getattr(enterprise, name) for name in enterprise.__all__)
    return tuple(obj for obj in named if _is_model(obj))


ROOTS: tuple[type[BaseModel], ...] = (
    DeviceSettingsData,
    QosData,
    FirewallData,
    WanData,
    ControlPlaneData,
    ImageUpdateData,
    ManagementPlaneData,
    *_enterprise_models(),
)
