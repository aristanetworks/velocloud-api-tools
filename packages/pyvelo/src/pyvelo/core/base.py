"""VcoModel, the base of the model declarations, and the API transport types."""

# pyright: reportImportCycles=false

from __future__ import annotations

import datetime as dt
import functools
import sys
import types
import uuid
from collections.abc import (
    Callable,
    Collection,
    Hashable,
    Iterable,
    Mapping,
    Sequence,
)
from enum import IntEnum
from typing import (
    Annotated,
    ClassVar,
    Final,
    Literal,
    Protocol,
    Self,
    TypeIs,
    Union,  # pyright: ignore[reportDeprecated]
    cast,
    get_args,
    get_origin,
    override,
)

import annotated_types
from pydantic import (
    MISSING,
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Discriminator,
    Field,
    PrivateAttr,
    SerializationInfo,
    SerializerFunctionWrapHandler,
    StrictFloat,
    StrictInt,
    StrictStr,
    Tag,
    model_serializer,
    model_validator,
)
from pydantic.alias_generators import to_camel
from pydantic.fields import FieldInfo

from pyvelo.engine import json as engine_json
from pyvelo.engine.annotations import declared_layer_kind
from pyvelo.engine.json import same_json as same_json  # noqa: PLC0414 (re-exported for the importers of core.base)

from .fields import (
    Alias,
    ConfigContext,
    DottedQuad,
    WireOmit,
    apply_vco_markers,
    get_key_spec,
    get_ref_only,
    is_positional,
)
from .owned import Owned, unwrap

type JsonObject = dict[str, object]
"""A JSON object: a dump or a pydantic context."""


class IdentityLookup(Protocol):
    """What a derived ref needs to find a loaded identity by one of its IDs.

    Satisfied by ``pyvelo.resolvers.base.ResolverRegistry``.
    """

    def lookup_by[T](
        self, identity_type: type[T], accessor: Callable[[T], object], value: object, /
    ) -> T:
        """The first loaded *identity_type* whose *accessor* gives *value*."""
        ...

    def identities[T](self, identity_type: type[T], /) -> Collection[T]:
        """The loaded identities of *identity_type*; empty when none are loaded."""
        ...


# ---------------------------------------------------------------------------
# Runtime narrowing helpers
# ---------------------------------------------------------------------------
# Patches, pydantic contexts and field values reach this module untyped. A
# bare ``isinstance(x, dict)`` narrows to ``dict[Unknown, Unknown]``; these
# helpers narrow to ``object`` elements instead, so code that uses the
# elements still has to check their types.


is_list = cast("Callable[[object], TypeIs[list[object]]]", engine_json.is_list)
is_dict = cast("Callable[[object], TypeIs[dict[object, object]]]", engine_json.is_dict)


def is_int(value: object) -> TypeIs[int]:
    """Whether *value* is an int and not a bool."""
    return isinstance(value, int) and not isinstance(value, bool)


def is_number(value: object) -> TypeIs[int | float]:
    """Whether *value* is an int or float and not a bool."""
    return isinstance(value, int | float) and not isinstance(value, bool)


def aware_time(value: object) -> dt.datetime | None:
    """The time an ISO 8601 string with an offset names, else None."""
    if not isinstance(value, str):
        return None
    try:
        parsed = dt.datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _is_mapping(value: object) -> TypeIs[Mapping[object, object]]:
    return isinstance(value, Mapping)


def _is_vco_model_type(tp: object) -> TypeIs[type[VcoModel]]:
    return isinstance(tp, type) and issubclass(tp, VcoModel)


def _field_value(obj: object, name: str) -> object:
    """``getattr`` typed ``object`` instead of ``Any``."""
    value: object = getattr(obj, name)
    return value


def _level_from_context(context: object) -> ConfigContext | None:
    """Read ``config_level`` from a pydantic validation or serialization context."""
    level = context.get("config_level") if _is_mapping(context) else None
    return level if isinstance(level, ConfigContext) else None


def _field_alias(field_info: FieldInfo, python_name: str) -> str:
    """Get the field's serialization key.

    Falls back to the camelCase alias_generator.
    """
    if field_info.serialization_alias is not None:
        return field_info.serialization_alias
    if field_info.alias is not None:
        return field_info.alias
    return to_camel(python_name)


# ---------------------------------------------------------------------------
# Typed wire placement
# ---------------------------------------------------------------------------


_OMITTED_AT = {"edge_only": ConfigContext.PROFILE, "profile_only": ConfigContext.EDGE}


def _omitted_level(field_info: FieldInfo) -> ConfigContext | None:
    """The typed dump that leaves out this field, including a stated value."""
    from .layers import field_kind  # noqa: PLC0415 (layers imports this module)

    field = field_kind(field_info)
    if field.kind in _OMITTED_AT:
        return _OMITTED_AT[field.kind]
    for mark in field.metadata:
        if declared_layer_kind(mark) == "flag" or mark is WireOmit.PROFILE:
            return ConfigContext.PROFILE
        if mark is WireOmit.EDGE:
            return ConfigContext.EDGE
        if mark is WireOmit.OTHER_LAYER:
            for rule in field.metadata:
                kind = declared_layer_kind(rule)
                if kind is not None and kind in _OMITTED_AT:
                    return _OMITTED_AT[kind]
            raise ValueError(
                "WireOmit.OTHER_LAYER needs an edge_only or profile_only Layering"
            )
    return None


def same_state(a: object, b: object) -> bool:
    """Whether *a* and *b* are equal or dump to the same JSON at *a*'s config level."""
    if a == b:
        return True
    level = a.config_context if isinstance(a, VcoModel) else None
    context = {"config_level": level} if level is not None else None
    return _plain(a, context) == _plain(b, context)


def _plain(value: object, context: dict[str, ConfigContext] | None) -> object:
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json", by_alias=False, context=context)
    if is_list(value):
        return [_plain(v, context) for v in value]
    if is_dict(value):
        return {k: _plain(v, context) for k, v in value.items()}
    return value


# ---------------------------------------------------------------------------
# RefOnly fields
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# VcoModel
# ---------------------------------------------------------------------------


def _register_parametrization(cls: type[BaseModel]) -> None:
    """Make a parametrized generic model findable by pickle.

    ``Data[Edge]`` is a class made when it is first written, named
    ``Data[Edge]`` and found nowhere, so an instance of it, or a plan or an
    error that holds the class, cannot be pickled. It is put in the module of
    the generic class under that name, which is where pickle looks.
    """
    metadata = cls.__pydantic_generic_metadata__
    if metadata["origin"] is None or metadata["parameters"]:
        return
    module = sys.modules.get(cls.__module__)
    if module is not None:
        _ = module.__dict__.setdefault(cls.__qualname__, cls)


@functools.cache
def _ref_only_keys(cls: type[BaseModel]) -> dict[str, str]:
    found: dict[str, str] = {}
    for name, field_info in cls.model_fields.items():
        if get_ref_only(field_info) is not None:
            found[name] = name
            found[_field_alias(field_info, name)] = name
    return found


class VcoModel(BaseModel):
    """The base of every VCO model: python field names, camelCase on the wire."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        alias_generator=to_camel,
        use_enum_values=True,
        serialize_by_alias=True,
        validate_by_alias=True,
        validate_by_name=True,
        hide_input_in_errors=True,
    )

    _config_context: ConfigContext | None = PrivateAttr(default=None)

    def __init__(self, /, **data: object) -> None:
        """Build the model from *data*; a ``RefOnly`` field given here is refused."""
        keys = _ref_only_keys(type(self))
        given = sorted({keys[key] for key in data if key in keys})
        if given:
            name = type(self).__name__
            raise TypeError(
                f"{name}.{given[0]} is a RefOnly field (it stands for a ref row and"
                " a constructor never reads it): assign it after construction, or"
                " state it in a draft or a document"
            )
        super().__init__(**data)

    # pydantic validates input through a subclass's own __init__ unless it is marked so.
    __init__.__pydantic_base_init__ = True  # pyright: ignore[reportFunctionMemberAccess] (pydantic's own marker)

    @override
    def model_post_init(self, validation_context: object, /) -> None:
        level = _level_from_context(validation_context)
        if level is not None:
            self._config_context = level

    @override
    @classmethod
    def __pydantic_on_complete__(cls) -> None:
        super().__pydantic_on_complete__()
        _register_parametrization(cls)
        apply_vco_markers(cls)

    @property
    def config_context(self) -> ConfigContext | None:
        """The config level set on this instance, if any."""
        return self._config_context

    def for_edge(self) -> Self:
        """Set the edge config level on this model and every model inside it."""
        _set_level(self, ConfigContext.EDGE)
        return self

    def for_profile(self) -> Self:
        """Set the profile config level on this model and every model inside it."""
        _set_level(self, ConfigContext.PROFILE)
        return self

    @model_serializer(mode="wrap")
    def _serialize(
        self, handler: SerializerFunctionWrapHandler, info: SerializationInfo
    ) -> JsonObject:
        context: object = info.context
        context_level = _level_from_context(context)
        dumped: JsonObject = handler(self)
        level = context_level if context_level is not None else self.config_context
        # pydantic passes None for by_alias when the caller did not set it.
        by_alias = info.by_alias is not False
        dumped = self._finish_dump(dumped, by_alias=by_alias)
        if level is None:
            return dumped

        for name, field_info in type(self).model_fields.items():
            if (
                unwrap(_field_value(self, name)) is MISSING
                or _omitted_level(field_info) is level
            ):
                key = _field_alias(field_info, name) if by_alias else name
                _ = dumped.pop(key, None)
        return dumped

    def _finish_dump(self, dumped: JsonObject, *, by_alias: bool) -> JsonObject:
        """The last step of a dump of this model; a subclass changes *dumped* here."""
        del by_alias
        return dumped


def _set_level(value: object, level: ConfigContext) -> None:
    if isinstance(value, VcoModel):
        value._config_context = level  # pyright: ignore[reportPrivateUsage]
        for name in type(value).model_fields:
            _set_level(_field_value(value, name), level)
        extra: Mapping[str, object] = value.model_extra or {}
        for item in extra.values():
            _set_level(item, level)
    elif isinstance(value, Owned):
        _set_level(value.stored, level)  # pyright: ignore[reportUnknownMemberType]
    elif is_list(value):
        for item in value:
            _set_level(item, level)
    elif is_dict(value):
        for item in value.values():
            _set_level(item, level)


# ---------------------------------------------------------------------------
# Annotation introspection
# ---------------------------------------------------------------------------

_UNION_ORIGINS = (Union, types.UnionType)  # pyright: ignore[reportDeprecated]


def union_members(annotation: object) -> tuple[object, ...]:
    """Get the members of a Union annotation, or ``(annotation,)`` if it isn't one."""
    # On Python < 3.14, ``typing.Union[...]`` and PEP 604 ``X | Y`` have
    # distinct origins. ``T | MISSING`` produces a ``typing.Union`` because
    # MISSING is a sentinel instance rather than a class.
    if get_origin(annotation) in _UNION_ORIGINS:
        return get_args(annotation)
    return (annotation,)


def unwrap_annotated(tp: object) -> object:
    """Strip ``Annotated[...]`` wrappers, returning the underlying type."""
    while get_origin(tp) is Annotated:
        tp = get_args(tp)[0]
    return tp


def _held_type(fi: FieldInfo) -> object:
    """The type a field holds: its annotation, or the type inside its kind.

    The kind is the one ``field_kind`` finds.

    ``FieldInfo.annotation`` of a converted field is the carrier, so every
    reader of a field's type reads it here.
    """
    from .layers import field_kind  # noqa: PLC0415 (layers imports this module)

    return field_kind(fi).inner_type


def discriminator_of(annotation: object) -> object | None:
    """The discriminator of the union *annotation* is, or None if it has none.

    It is read from the ``Annotated`` layers around the union: a
    ``Discriminator``'s, or a ``Field(discriminator=...)``'s. It is a callable
    or the name of a field.
    """
    while get_origin(annotation) is Annotated:
        args = get_args(annotation)
        for meta in args[1:]:
            found = (
                meta.discriminator
                if isinstance(meta, (Discriminator, FieldInfo))
                else None
            )
            if isinstance(found, Discriminator):
                found = found.discriminator
            if found is not None:
                return found
        annotation = args[0]
    return None


def _literal_values(annotation: object) -> tuple[object, ...]:
    """The values of the ``Literal`` members of *annotation*."""
    return tuple(
        value
        for member in union_members(unwrap_annotated(annotation))
        if get_origin(inner := unwrap_annotated(member)) is Literal
        for value in get_args(inner)
    )


type _KindReader = Callable[[object], type[VcoModel] | None]


def kind_reader(
    annotation: object, variants: Sequence[type[VcoModel]]
) -> _KindReader | None:
    """What gives the variant of a value of the union *annotation*, or None.

    None when the union has no discriminator. A callable discriminator gives
    a tag, and the variant is the one with that ``Tag``. A discriminator that
    names a field gives the variant whose ``Literal`` holds the value of that
    field (``_field_kind_reader``). The reader gives None for a value whose
    tag no variant has.
    """
    discriminator = discriminator_of(annotation)
    if isinstance(discriminator, str):
        return _field_kind_reader(discriminator, variants)
    if not callable(discriminator):
        return None
    by_tag: dict[Hashable, type[VcoModel]] = {}
    for member in union_members(unwrap_annotated(annotation)):
        variant = unwrap_annotated(member)
        if get_origin(member) is not Annotated or not _is_vco_model_type(variant):
            continue
        for meta in get_args(member)[1:]:
            if isinstance(meta, Tag):
                _ = by_tag.setdefault(meta.tag, variant)
    tagged = cast("Callable[[object], Hashable]", discriminator)
    return lambda value: by_tag.get(tagged(value))


def _field_kind_reader(name: str, variants: Sequence[type[VcoModel]]) -> _KindReader:
    """The variant whose ``Literal`` field *name* holds a value's, else None.

    The value of the field is read from an object under the field's key or
    its python name, and from a model as its attribute.
    """
    by_value: dict[object, type[VcoModel]] = {}
    keys: list[str] = []
    for variant in variants:
        field_info = variant.model_fields.get(name)
        if field_info is None:
            continue
        keys.append(_field_alias(field_info, name))
        for value in _literal_values(_held_type(field_info)):
            _ = by_value.setdefault(value, variant)
    keys.append(name)

    def read(value: object) -> type[VcoModel] | None:
        if is_dict(value):
            tag = next((value[k] for k in keys if k in value), None)
        else:
            tag = cast("object", getattr(value, name, None))
        try:
            return by_value.get(tag)
        except TypeError:  # a value no Literal holds, and not hashable
            return None

    return read


type ListKind = Literal["keyed", "value", "positional", "undeclared", "untyped", "map"]
"""How the items of a list field are told apart (``list_kind``).

``"undeclared"`` is a list of models with neither ``KeyField`` nor
``Positional()``, kept apart from ``"positional"`` so that such lists can be counted.
"""


def _is_model_members(members: Iterable[object]) -> bool:
    """True if *members* is non-empty and every one is a VcoModel class."""
    kept = list(members)
    return bool(kept) and all(_is_vco_model_type(m) for m in kept)


def _members_without_missing_and_none(annotation: object) -> list[object]:
    """The union members of *annotation* as written.

    ``MISSING`` and ``None`` are left out.
    """
    return [
        inner
        for member in union_members(unwrap_annotated(annotation))
        for inner in [unwrap_annotated(member)]
        if inner is not MISSING and inner is not type(None)
    ]


def wire_name(model: type[VcoModel], name: str) -> str:
    """The JSON key field *name* of *model* is written under.

    Raises ``ValueError`` if *model* has no field of that name.
    """
    field_info = model.model_fields.get(name)
    if field_info is None:
        raise ValueError(f"{model.__name__} has no field '{name}'")
    return _field_alias(field_info, name)


def field_models(field_info: FieldInfo) -> tuple[type[VcoModel], ...]:
    """Every ``VcoModel`` class the value of a field can hold, in the order written.

    The field's own class, the classes of the items of a list, the classes of
    the values of a map and the variants of a union, each once. ``MISSING``,
    ``None`` and plain types add nothing, so a field of plain values gives an
    empty tuple.
    """
    found: dict[type[VcoModel], None] = {}
    _collect_models(_held_type(field_info), found)
    return tuple(found)


def _collect_models(annotation: object, found: dict[type[VcoModel], None]) -> None:
    """Add to *found* the ``VcoModel`` classes *annotation* is made of, in order."""
    annotation = unwrap_annotated(annotation)
    if _is_vco_model_type(annotation):
        _ = found.setdefault(annotation)
    elif get_origin(annotation) in (*_UNION_ORIGINS, list, dict, tuple):
        for member in get_args(annotation):
            _collect_models(member, found)


def is_value_type(member: object) -> bool:
    """Whether a list of *member* is a list of values, told apart by value."""
    return (
        any(member is t for t in (str, int, uuid.UUID, DottedQuad))
        or get_origin(member) is Literal
    )


def list_kind(field_info: FieldInfo) -> ListKind | None:  # noqa: C901 (existing: split it when it next changes)
    """How a list field's items are told apart, or None if it is not a list.

    A ``dict`` of models is ``"map"``. Of lists: ``"keyed"`` has a
    ``KeyField``, ``"positional"`` has ``Positional()``, ``"undeclared"`` is a
    list of models with neither, ``"value"`` is a list of ``str``, ``int``,
    ``UUID`` or ``Literal`` values,
    ``"untyped"`` is any other list. ``MISSING`` and ``None`` in a union are
    set aside.
    """
    is_dict_of_models = False
    has_list = False
    element_kind: Literal["model", "value", "other"] = "other"
    for member in _members_without_missing_and_none(_held_type(field_info)):
        origin = get_origin(member)
        args = get_args(member)
        if origin is dict and len(args) == 2:  # noqa: PLR2004  # dict[K, V] has two type arguments
            value_members = _members_without_missing_and_none(args[1])
            is_dict_of_models = is_dict_of_models or _is_model_members(value_members)
        elif member is list or origin is list:
            has_list = True
            element_members = _members_without_missing_and_none(args[0]) if args else []
            if _is_model_members(element_members):
                element_kind = "model"
            elif element_members and all(is_value_type(m) for m in element_members):
                element_kind = "value"
    if is_dict_of_models and not has_list:
        return "map"
    if not has_list:
        return None
    if get_key_spec(field_info) is not None:
        return "keyed"
    if is_positional(field_info):
        return "positional"
    if element_kind == "model":
        return "undeclared"
    return "value" if element_kind == "value" else "untyped"


# ---------------------------------------------------------------------------
# Context introspection
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Paginated model
# ---------------------------------------------------------------------------


class PaginatedVcoModel(VcoModel):
    """A request of a paginated VCO method; ``next_page_link`` is the page to read."""

    next_page_link: str | MISSING = Field(default=MISSING)  # ty: ignore[invalid-type-form]
    max_page_size: ClassVar[int] = 2000
    """The largest page the VCO serves for this method."""

    @classmethod
    def page_size_for(cls, max_items: int | None) -> int:
        """The page size for a read of at most *max_items* items; None for no cap."""
        if max_items is None:
            return cls.max_page_size
        return max(1, min(max_items, cls.max_page_size))


# ---------------------------------------------------------------------------
# JSON-RPC types
# ---------------------------------------------------------------------------


class JsonRpcRequest[ParamsT](VcoModel):
    """A JSON-RPC 2.0 request of *method* with *params*; its ``id`` is a time in ms."""

    jsonrpc: Literal["2.0"] = Field(default="2.0")
    id_: Annotated[int | str | None, Alias("id")] = Field(
        default_factory=lambda: int(1000 * dt.datetime.now(dt.UTC).timestamp())
    )
    method: str
    params: ParamsT | None = Field(default=None)


class JsonRpcError(VcoModel):
    """The error of a JSON-RPC response: its code, its message and the VCO's data."""

    code: int
    message: str
    data: dict[str, object] | str | list[object] | None = Field(default=None)


class JsonRpcResponse[ResultT](VcoModel):
    """A JSON-RPC 2.0 response, with its ``result`` or its ``error``."""

    jsonrpc: Literal["2.0"] = Field(default="2.0")
    id_: Annotated[int | str | None, Alias("id")] = None
    result: ResultT | None = Field(default=None)
    error: JsonRpcError | None = Field(default=None)


# ---------------------------------------------------------------------------
# Pagination
# ---------------------------------------------------------------------------


class PaginationMetadata(VcoModel):
    """The ``metaData`` of a page: whether ``more`` pages follow, and their cursors."""

    limit: int | None = None
    more: bool
    next_page_link: str | None = Field(default=None)
    prev_page_link: str | None = Field(default=None)


class PaginatedResult[ItemT: BaseModel](VcoModel):
    """One page of a paginated VCO method: its ``data`` and its ``metaData``."""

    metadata: Annotated[PaginationMetadata, Alias("metaData")]
    data: list[ItemT]


class RowsModifiedConfirmation(VcoModel):
    """The answer of a VCO write: the count of rows it changed, or an error."""

    error: str | None = None
    rows: int | None = None


class InsertionConfirmation(VcoModel):
    """The answer of a VCO insert: the new row's ``id``."""

    id_: Annotated[int, Alias("id")]


# ---------------------------------------------------------------------------
# API filters
# ---------------------------------------------------------------------------


TREE_MAX_DEPTH: Final = 20

type TreeOperator = Literal[
    "is",
    "isNot",
    "in",
    "notIn",
    "contains",
    "notContains",
    "greaterThan",
    "greaterOrEquals",
    "lesserThan",
    "lesserOrEquals",
    "startsWith",
    "notStartsWith",
    "endsWith",
    "notEndsWith",
    "isNull",
    "isNotNull",
]
"""The operators a tree filter leaf takes."""

NULL_TREE_OPERATORS: Final[frozenset[TreeOperator]] = frozenset({"isNull", "isNotNull"})


class ApiTreeFilter(VcoModel):
    """A leaf of a tree filter; a null test carries no ``value``."""

    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid")

    field: str
    operator: TreeOperator
    value: (
        StrictStr
        | StrictInt
        | StrictFloat
        | list[StrictStr | StrictInt | StrictFloat]
        | MISSING  # ty: ignore[invalid-type-form]
    ) = MISSING

    @model_validator(mode="after")
    def _check_value(self) -> Self:
        if self.operator in NULL_TREE_OPERATORS:
            if self.value is not MISSING:
                raise ValueError(
                    f"{self.operator} takes no value: the VCO refuses a leaf that "
                    f"tests for null and also carries one, so leave the value out"
                )
        elif self.value is MISSING:
            raise ValueError(
                f"{self.operator} needs a value: a leaf without one is refused by "
                f"the VCO, so give the value to compare or use isNull or isNotNull"
            )
        return self


def tree_depth(node: ApiFilterTree) -> int:
    """The levels of *node*: 1 for a leaf, one more per enclosing group."""
    if isinstance(node, ApiTreeAnd):
        children = node.and_
    elif isinstance(node, ApiTreeOr):
        children = node.or_
    else:
        return 1
    return 1 + max(tree_depth(child) for child in children)


def _check_tree_depth(node: ApiTreeAnd | ApiTreeOr) -> None:
    if tree_depth(node) > TREE_MAX_DEPTH:
        raise ValueError(
            f"a tree filter nests at most {TREE_MAX_DEPTH} levels: the VCO refuses "
            f"a deeper one, so split the conditions into fewer nested groups"
        )


class ApiTreeAnd(VcoModel):
    """A tree filter group that holds when all of its children do."""

    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid")

    and_: Annotated[
        list[ApiFilterTree], annotated_types.Len(min_length=1), Alias("and")
    ]

    @model_validator(mode="after")
    def _check_depth(self) -> Self:
        _check_tree_depth(self)
        return self


class ApiTreeOr(VcoModel):
    """A tree filter group that holds when any one of its children does."""

    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid")

    or_: Annotated[list[ApiFilterTree], annotated_types.Len(min_length=1), Alias("or")]

    @model_validator(mode="after")
    def _check_depth(self) -> Self:
        _check_tree_depth(self)
        return self


def _tree_discriminator(v: object) -> str | None:
    if is_dict(v):
        if "and" in v or "and_" in v:
            return "and"
        return "or" if "or" in v or "or_" in v else "leaf"
    if isinstance(v, ApiTreeAnd):
        return "and"
    if isinstance(v, ApiTreeOr):
        return "or"
    return "leaf" if isinstance(v, ApiTreeFilter) else None


type ApiFilterTree = Annotated[
    (
        Annotated[ApiTreeFilter, Tag("leaf")]
        | Annotated[ApiTreeAnd, Tag("and")]
        | Annotated[ApiTreeOr, Tag("or")]
    ),
    Discriminator(_tree_discriminator),
]
"""A link insights filter: one leaf or an ``and``/``or`` group, nested to 20 levels."""

ApiTreeAnd.model_rebuild()
ApiTreeOr.model_rebuild()
# Each group embeds the other's schema; a second pass carries the aliases set late.
ApiTreeAnd.model_rebuild(force=True)
ApiTreeOr.model_rebuild(force=True)


# ---------------------------------------------------------------------------
# Utility types
# ---------------------------------------------------------------------------


class Tinyint(IntEnum):
    """A VCO flag sent as 0 or 1."""

    ZERO = 0
    ONE = 1


_EPOCH = dt.datetime.fromtimestamp(0, dt.UTC)


def check_time_is_never(timestamp: object) -> object:
    """Map VCO's "never" timestamp (``0000-00-00 00:00:00``) to the Unix epoch."""
    if isinstance(timestamp, str) and timestamp.startswith("0000-00-00 00:00:00"):
        return _EPOCH

    # VCO's shared js_date_formats schema also accepts the JavaScript/HTTP
    # representation, for example "Thu Sep 10 2026 21:40:51 GMT+0000 (UTC)".
    # Convert it to the same aware datetime representation used for ISO input.
    if isinstance(timestamp, str):
        date_part, separator, timezone_label = timestamp.rpartition(" (")
        timezone_name = timezone_label[:-1] if timezone_label.endswith(")") else ""
        if separator and timezone_name.replace("_", "").isalnum():
            try:
                return dt.datetime.strptime(date_part, "%a %b %d %Y %H:%M:%S GMT%z")
            except ValueError:
                pass

    return timestamp


type VcoTimestamp = Annotated[AwareDatetime, BeforeValidator(check_time_is_never)]


class ApiInterval(VcoModel):
    """The time interval of a VCO request: its ``start``, and its ``end`` when given."""

    start: VcoTimestamp
    end: VcoTimestamp | MISSING = MISSING  # ty: ignore[invalid-type-form]


def missing_or[T, D](value: T | MISSING, default: D) -> T | D:  # ty: ignore[invalid-type-form]
    """Return *value* unless it is MISSING, in which case return *default*."""
    return default if value is MISSING else value


value_or = missing_or
"""Alias of :func:`missing_or`."""
