"""VcoModel, the base of the model declarations, and the API transport types."""

from __future__ import annotations

import datetime as dt
import sys
import types
from enum import IntEnum
from typing import (
    TYPE_CHECKING,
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
    StrictFloat,
    StrictInt,
    StrictStr,
    Tag,
    model_validator,
)
from pydantic.alias_generators import to_camel

from .fields import Alias, apply_vco_markers
from .json import is_dict as _is_json_dict
from .json import is_list as _is_json_list
from .json import same_json as same_json  # noqa: PLC0414 (re-exported for the importers of core.base)

if TYPE_CHECKING:
    from collections.abc import (
        Callable,
        Collection,
    )

    from pydantic.fields import FieldInfo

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


is_list = cast("Callable[[object], TypeIs[list[object]]]", _is_json_list)
is_dict = cast("Callable[[object], TypeIs[dict[object, object]]]", _is_json_dict)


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


def _is_vco_model_type(tp: object) -> TypeIs[type[VcoModel]]:
    return isinstance(tp, type) and issubclass(tp, VcoModel)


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
# VcoModel
# ---------------------------------------------------------------------------


def _register_parametrization(cls: type[BaseModel]) -> None:
    """Make a parametrized generic model findable by pickle.

    ``JsonRpcResponse[int]`` is a class made when it is first written and found
    nowhere, so an instance of it cannot be pickled. It is put in the module of the
    generic class under that name, which is where pickle looks.
    """
    metadata = cls.__pydantic_generic_metadata__
    if metadata["origin"] is None or metadata["parameters"]:
        return
    module = sys.modules.get(cls.__module__)
    if module is not None:
        _ = module.__dict__.setdefault(cls.__qualname__, cls)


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

    @override
    @classmethod
    def __pydantic_on_complete__(cls) -> None:
        super().__pydantic_on_complete__()
        _register_parametrization(cls)
        apply_vco_markers(cls)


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
    _collect_models(field_info.annotation, found)
    return tuple(found)


def _collect_models(annotation: object, found: dict[type[VcoModel], None]) -> None:
    """Add to *found* the ``VcoModel`` classes *annotation* is made of, in order."""
    annotation = unwrap_annotated(annotation)
    if _is_vco_model_type(annotation):
        _ = found.setdefault(annotation)
    elif get_origin(annotation) in (*_UNION_ORIGINS, list, dict, tuple):
        for member in get_args(annotation):
            _collect_models(member, found)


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
