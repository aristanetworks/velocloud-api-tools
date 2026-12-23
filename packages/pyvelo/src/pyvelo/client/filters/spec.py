"""What a read method lets a caller filter on, and where each field is filtered.

A ``FilterSpec`` is declared once per method. It checks a caller's filter and gives the
MCP filter schema. Each ``Field`` has a pyvelo name (a frame column), a value type and a
where-kind.

Value types, with the operators each allows by default (``Field.ops`` narrows them to
what the VCO honors):

| type | value | default operators |
| --- | --- | --- |
| ``Text`` | string | equality and list tests, the text matches, null tests |
| ``Number`` | number | equality, list and order tests, ``between``, null tests |
| ``Integer`` | integer, not a bool | as ``Number`` |
| ``Date`` | ISO 8601 string | as ``Number`` |
| ``Bool`` | true or false | ``==`` ``!=`` ``in`` ``not_in`` |
| ``EnumOf(E)`` | a value of the enum ``E``, or a name with ``by_name`` | as ``Bool`` |
| ``IdOf(...)`` | integer pyvelo ID, resolved through ``ids`` | as ``Bool`` |

Where-kinds, which say how a condition on the field reaches the rows:

| where | built by | meaning |
| --- | --- | --- |
| server | ``server(vco_name)`` | a condition in the VCO's filter object |
| param | ``param(request_field)`` | a request field of the call, such as IDs |
| param | ``param(field, server=name)`` | top-level ``==``/``in`` there, else server |
| client | ``client(accessor)`` | tested here on each item, by dotted attribute path |

Declarations that shape what is sent beyond the caller's filter and sort:

| declaration | on | meaning |
| --- | --- | --- |
| ``server_values`` | ``Field`` | the only values the VCO filters; others tested here |
| ``server_ops`` | ``Field`` | the only operators the VCO filters; others tested here |
| ``vco_only`` | ``Field`` | a server field pyvelo cannot test; the rest refused |
| ``root_only`` | ``Field`` | a server field the VCO reads at the top level only |
| ``widen`` | ``FilterSpec`` | ``Widen``s lifting a narrowing the VCO makes itself |
| ``default_sort`` | ``FilterSpec`` | sent and reported when the caller gives no sort |
| ``ranks`` | ``FilterSpec`` | metrics the VCO ranks by, descending, as ``sort`` |
| ``quick_search`` | ``FilterSpec`` | a ``QuickSearch``: fields, ``literal`` form |

``literal`` matches the text literally: ``escape`` escapes backslash, ``%`` and ``_``,
``native`` sends the text as given.
"""

import hashlib
import json
import types
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from enum import Enum
from typing import (
    Any,
    Final,
    Literal,
    NamedTuple,
    Protocol,
    Union,  # pyright: ignore[reportDeprecated]  # origin of typing.Optional
    get_args,
    get_origin,
    get_type_hints,
)

from pydantic import BaseModel

from pyvelo.core.base import JsonObject, aware_time
from pyvelo.core.filters import (
    EQUALITY_OPS,
    LIST_OPS,
    NULL_OPS,
    PATTERN_OPS,
    Condition,
    Filter,
    Op,
    SortKey,
    iter_conditions,
)
from pyvelo.core.model import VcoModel
from pyvelo.core.narrowing import is_int, is_number

type ItemType = type[BaseModel | tuple[Any, ...]]
type SortDir = Literal["ASC", "DESC"]
type SortItemOf = Callable[[str, SortDir], VcoModel]


def _attributes(type_: object) -> dict[str, object] | None:
    """The annotations of a pydantic model or ``NamedTuple``, else None."""
    if isinstance(type_, type) and issubclass(type_, BaseModel):
        return {name: info.annotation for name, info in type_.model_fields.items()}
    if (
        isinstance(type_, type)
        and issubclass(type_, tuple)
        and hasattr(type_, "_fields")
    ):
        return dict(get_type_hints(type_))
    return None


def _walkable(annotation: object) -> type | None:
    """The model or ``NamedTuple`` an annotation (or a member of its union) names."""
    members: tuple[object, ...] = (annotation,)
    if get_origin(annotation) in (Union, types.UnionType):  # pyright: ignore[reportDeprecated]
        members = get_args(annotation)
    return next(
        (m for m in members if isinstance(m, type) and _attributes(m) is not None),
        None,
    )


class FilterError(ValueError):
    """A filter or declaration the VCO would answer wrongly, or silently ignore.

    A wrong-shaped value raises pydantic ``ValidationError``; both are ``ValueError``.
    """


class WireForm[W](Protocol):
    """The encoder of one VCO filter shape."""

    def encode(self, server: Filter) -> W:
        """The server-side filter in the shape the VCO method takes."""
        ...

    def carries(self, filter: Filter) -> bool:  # noqa: A002
        """Whether the shape can hold *filter* without narrowing or widening it."""
        ...

    def conditions(self, filter: Filter) -> list[Condition]:  # noqa: A002
        """The conditions the VCO gets for *filter*, a merged ``Any_`` as one."""
        ...


@dataclass(frozen=True)
class TextType:
    """Free text."""


@dataclass(frozen=True)
class NumberType:
    """A number, or only an integer when ``integer`` is set."""

    integer: bool = False


@dataclass(frozen=True)
class BoolType:
    """True or false."""


@dataclass(frozen=True)
class DateType:
    """An ISO 8601 date or time."""


@dataclass(frozen=True)
class EnumOf:
    """One member of an enum, sent as its value, or as its name when ``by_name``."""

    enum: type[Enum]
    by_name: bool = False

    @property
    def values(self) -> tuple[str, ...]:
        """The texts a filter value may be: member names or member values."""
        return tuple(self.wire(member) for member in self.enum)

    def wire(self, member: Enum) -> str:
        """The text of *member* the VCO filters by."""
        return member.name if self.by_name else str(member.value)


@dataclass(frozen=True)
class IdOf[I]:
    """An integer pyvelo ID, resolved through ``ids`` to the value the VCO takes."""

    identity: type[I]
    by: Callable[[I], int]
    vco: Callable[[I], str]
    vco_field: str


type ValueType = TextType | NumberType | BoolType | DateType | EnumOf | IdOf[Any]

Text: Final = TextType()
Number: Final = NumberType()
Integer: Final = NumberType(integer=True)
Bool: Final = BoolType()
Date: Final = DateType()


def _in_op_order(ops: frozenset[Op]) -> tuple[Op, ...]:
    return tuple(op for op in get_args(Op.__value__) if op in ops)


_EQUALITY: Final = _in_op_order(EQUALITY_OPS)
_TEXT_OPS: Final = _in_op_order(EQUALITY_OPS | PATTERN_OPS | NULL_OPS)
_ORDERED_OPS: Final[tuple[Op, ...]] = (
    "==",
    "!=",
    ">",
    ">=",
    "<",
    "<=",
    "between",
    "in",
    "not_in",
    "is_null",
    "is_not_null",
)
_ARRAY_VALUE_OPS: Final[frozenset[Op]] = LIST_OPS | frozenset[Op]({"between"})


def default_ops(type_: ValueType) -> tuple[Op, ...]:
    """The operators a value type allows before a field narrows them."""
    if isinstance(type_, TextType):
        return _TEXT_OPS
    if isinstance(type_, NumberType | DateType):
        return _ORDERED_OPS
    return _EQUALITY


@dataclass(frozen=True)
class Server:
    """Filtered by a condition in the VCO's filter object."""

    vco_name: str


@dataclass(frozen=True)
class Param:
    """Filtered by a request field of the call, else by ``vco_name`` when set."""

    request_field: str
    vco_name: str | None = None


@dataclass(frozen=True)
class Client:
    """Filtered here on each returned item."""

    accessor: str


type Where = Server | Param | Client


def _named(kind: str, name: str) -> str:
    if not name:
        raise FilterError(
            f"a {kind} field needs a name: an empty one would match no key of the "
            f"read, so every condition on the field would be silently dropped"
        )
    return name


def server(vco_name: str) -> Server:
    """A field filtered by the VCO under *vco_name*."""
    return Server(_named("server", vco_name))


def param(request_field: str, *, server: str | None = None) -> Param:
    """A field filtered through *request_field*, or the VCO's filter as *server*."""
    return Param(
        _named("param", request_field),
        None if server is None else _named("server", server),
    )


def client(accessor: str) -> Client:
    """A field tested on each returned item at the dotted path *accessor*."""
    return Client(_named("client", accessor))


type _ServerFlag = Literal["root_only", "vco_only"]

_SERVER_ONLY: Final[Mapping[_ServerFlag, str]] = {
    "root_only": "only a condition sent to the VCO has a top level to keep it at",
    "vco_only": (
        "only the VCO's filter object could apply it, so its conditions would be "
        "dropped"
    ),
}


@dataclass(frozen=True)
class Field:
    """One filterable field of a read, its type and where it is filtered."""

    name: str
    type: ValueType
    where: Where
    ops: frozenset[Op] | None = dataclass_field(default=None, kw_only=True)
    sort: Literal["server", "client"] | None = dataclass_field(
        default=None, kw_only=True
    )
    sort_name: str | None = dataclass_field(default=None, kw_only=True)
    item: str | None = dataclass_field(default=None, kw_only=True)
    missing_is_null: bool = dataclass_field(default=False, kw_only=True)
    """The VCO returns this field's null as a value the item reads as missing, so a
    missing value is tested here as null."""
    negation_keeps_null: bool | None = dataclass_field(default=None, kw_only=True)
    """Overrides the spec's ``negation_keeps_null`` for this field when set."""
    equality_ignores_case: bool | None = dataclass_field(default=None, kw_only=True)
    """Overrides the spec's ``text_equality_ignores_case`` for this field when set."""
    server_values: frozenset[str] | None = dataclass_field(default=None, kw_only=True)
    """The only values the VCO filters this field by; others are tested here."""
    server_ops: frozenset[Op] | None = dataclass_field(default=None, kw_only=True)
    """The only operators the VCO filters this field by; others are tested here."""
    vco_only: bool = dataclass_field(default=False, kw_only=True)
    """Filtered and sorted by the VCO alone: pyvelo cannot read it on the items, so a
    condition or sort key the VCO cannot take is refused."""
    root_only: bool = dataclass_field(default=False, kw_only=True)
    """The VCO reads this field only at the top level of its filter, so a condition
    sent inside a group is refused."""

    def __post_init__(self) -> None:
        """Refuse operators the type does not allow and a bad sort, value or op set."""
        self._check_server_values()
        if (
            self.sort == "server"
            and not isinstance(self.where, Server)
            and self.sort_name is None
        ):
            raise FilterError(
                f"field {self.name!r} sorts on the server but is filtered by "
                f"{type(self.where).__name__.lower()}: without sort_name (the VCO's "
                f"sort attribute) the VCO has no name to sort it by, so the sort "
                f"would be ignored"
            )
        self._check_ops()
        self._check_server_ops()
        self._check_vco_only()
        self._check_root_only()

    def _require_server(self, flag: _ServerFlag) -> None:
        if not isinstance(self.where, Server):
            raise FilterError(
                f"field {self.name!r} is {flag} but is filtered by "
                f"{type(self.where).__name__.lower()}: {_SERVER_ONLY[flag]}. Declare "
                f"it with server(...)"
            )

    def _check_root_only(self) -> None:
        if self.root_only:
            self._require_server("root_only")

    def _check_vco_only(self) -> None:
        if not self.vco_only:
            return
        self._require_server("vco_only")
        if self.item is not None:
            raise FilterError(
                f"field {self.name!r} is vco_only and declares item {self.item!r}: "
                f"pyvelo never reads it on the items, so the path would promise a "
                f"test that never runs. Drop item"
            )
        if self.server_values is not None:
            raise FilterError(
                f"field {self.name!r} is vco_only and declares server_values: pyvelo "
                f"cannot test the other values, so every condition on them would be "
                f"refused. Declare the values in its type, such as EnumOf"
            )
        narrower = set(self.effective_ops) - (self.server_ops or frozenset())
        if self.server_ops is not None and narrower:
            raise FilterError(
                f"field {self.name!r} is vco_only and declares server_ops without "
                f"{listed(sorted(narrower))}: pyvelo cannot test those on the items, "
                f"so the field could never take them. Narrow ops instead"
            )
        if self.sort == "client":
            raise FilterError(
                f"field {self.name!r} is vco_only and sorts on the client: pyvelo "
                f"cannot read it on the items, so the order would be wrong. Sort it "
                f"on the server or not at all"
            )

    def _check_ops(self) -> None:
        if self.ops is None:
            return
        if not self.ops:
            raise FilterError(
                f"field {self.name!r} declares no operators: it could never be "
                f"filtered. Omit ops to take {listed(default_ops(self.type))}"
            )
        outside = self.ops - set(default_ops(self.type))
        if outside:
            raise FilterError(
                f"field {self.name!r} declares {listed(sorted(outside))}, which its "
                f"type does not allow: the type allows "
                f"{listed(default_ops(self.type))}"
            )

    def _check_server_set(
        self,
        declaration: Literal["server_values", "server_ops"],
        declared: frozenset[str] | None,
        noun: Literal["values", "operators"],
    ) -> None:
        if declared is None:
            return
        if not isinstance(self.where, Server):
            raise FilterError(
                f"field {self.name!r} declares {declaration} but is filtered by "
                f"{type(self.where).__name__.lower()}: the VCO never sees its "
                f"conditions, so the {noun} it filters would mean nothing. Declare "
                f"{declaration} on a server field"
            )
        if not declared:
            raise FilterError(
                f"field {self.name!r} declares empty {declaration}: no condition on "
                f"it could ever reach the VCO. Omit {declaration} to send all {noun}"
            )

    def _check_server_ops(self) -> None:
        self._check_server_set("server_ops", self.server_ops, "operators")
        if self.server_ops is None:
            return
        outside = self.server_ops - set(self.effective_ops)
        if outside:
            raise FilterError(
                f"field {self.name!r} declares server_ops {listed(sorted(outside))}, "
                f"which the field does not take: a caller could never use them. "
                f"The field takes {listed(self.effective_ops)}"
            )

    def _check_server_values(self) -> None:
        self._check_server_set("server_values", self.server_values, "values")
        if self.server_values is not None and not isinstance(self.type, TextType):
            raise FilterError(
                f"field {self.name!r} declares server_values but is not text: the "
                f"VCO's values are compared as text, so no condition on it would "
                f"ever reach the VCO. Declare server_values on a text field"
            )

    def vco_refusal(self, condition: Condition) -> str | None:
        """Why the VCO does not filter *condition*, or None when it does."""
        if not isinstance(self.where, Server) and self.vco_name is None:
            return (
                f"{self.name!r} is filtered by {type(self.where).__name__.lower()}, "
                f"not by the VCO"
            )
        vco_ops = self.server_ops
        if vco_ops is None:
            vco_ops = frozenset(self.effective_ops)
        if condition.op not in vco_ops:
            return (
                f"the VCO filters {self.name!r} only with "
                f"{listed(sorted(vco_ops))}, never with {condition.op!r}; "
                f"use one of those operators"
            )
        if self.server_values is None:
            return None
        value = condition.value
        values = value if isinstance(value, list) else [value]
        if condition.op in NULL_OPS or not all(
            isinstance(item, str) and item in self.server_values for item in values
        ):
            return (
                f"the VCO filters {self.name!r} only on "
                f"{listed(sorted(self.server_values))}, never on another value "
                f"or a null test"
            )
        return None

    def vco_filters(self, condition: Condition) -> bool:
        """Whether the VCO filters *condition*, by its field, operator and values."""
        return self.vco_refusal(condition) is None

    @property
    def vco_name(self) -> str | None:
        """The name the VCO's filter object takes this field by, if it takes it."""
        where = self.where
        if isinstance(where, Server | Param):
            return where.vco_name
        return None

    @property
    def item_path(self) -> str:
        """The dotted attribute path read on each result item when tested here."""
        if self.item is not None:
            return self.item
        if isinstance(self.where, Client):
            return self.where.accessor
        return self.name

    @property
    def effective_ops(self) -> tuple[Op, ...]:
        """The operators the field takes: the type's defaults narrowed by ``ops``."""
        allowed = default_ops(self.type)
        return (
            allowed
            if self.ops is None
            else tuple(op for op in allowed if op in self.ops)
        )

    def check_op(self, op: Op) -> None:
        """Refuse an operator the field does not take, naming the ones it does."""
        if op not in self.effective_ops:
            raise FilterError(
                f"field {self.name!r} does not take {op!r}: the read would ignore or "
                f"misread it. Allowed: {listed(self.effective_ops)}"
            )


def listed(items: Iterable[object]) -> str:
    """The items' reprs, comma-separated, for refusal messages."""
    return ", ".join(repr(item) for item in items)


def _is_date(value: object) -> bool:
    return aware_time(value) is not None


class AcceptedValues(NamedTuple):
    """A value type's description for a refusal, and its check."""

    description: str
    accepts: Callable[[object], bool]


def accepted_values(type_: ValueType) -> AcceptedValues:
    """How a value of *type_* is described, and its check."""
    if isinstance(type_, TextType):
        return AcceptedValues("a string", lambda v: isinstance(v, str))
    if isinstance(type_, NumberType):
        return (
            AcceptedValues("an integer", is_int)
            if type_.integer
            else AcceptedValues("a number", is_number)
        )
    if isinstance(type_, BoolType):
        return AcceptedValues("true or false", lambda v: isinstance(v, bool))
    if isinstance(type_, DateType):
        return AcceptedValues(
            "an ISO 8601 time with an offset, such as '2026-12-01T00:00:00Z'",
            _is_date,
        )
    if isinstance(type_, EnumOf):
        values = type_.values
        return AcceptedValues(
            f"one of {listed(values)}", lambda v: isinstance(v, str) and v in values
        )
    return AcceptedValues("an integer pyvelo ID", is_int)


def walk_item_path(
    field_name: str, item_type: ItemType | None, path: str
) -> Iterator[tuple[type, str, object]]:
    """Yield ``(owner, segment, annotation)`` along *path*, refusing a broken path."""
    if item_type is None:
        return
    owner: type | None = item_type
    walked: list[str] = []
    for segment in path.split("."):
        if owner is None or (attributes := _attributes(owner)) is None:
            raise FilterError(
                f"field {field_name!r} reads {path!r} on each item, but "
                f"{'.'.join(walked)!r} names no model to read {segment!r} from: "
                f"tested here it would match nothing"
            )
        if segment not in attributes:
            where = ".".join(walked) or "the items"
            raise FilterError(
                f"field {field_name!r} reads {path!r} on each item, "
                f"but {where} ({owner.__name__}) has no {segment!r}: tested here "
                f"it would match nothing. Attributes: {listed(attributes)}"
            )
        yield owner, segment, attributes[segment]
        walked.append(segment)
        owner = _walkable(attributes[segment])


def _scalar_schema(type_: ValueType) -> JsonObject:
    if isinstance(type_, TextType):
        return {"type": "string"}
    if isinstance(type_, NumberType):
        return {"type": "integer" if type_.integer else "number"}
    if isinstance(type_, BoolType):
        return {"type": "boolean"}
    if isinstance(type_, DateType):
        return {"type": "string", "format": "date-time"}
    if isinstance(type_, EnumOf):
        return {"enum": list(type_.values)}
    return {"type": "integer"}


def _value_schema(field_: Field) -> JsonObject | None:
    ops = field_.effective_ops
    scalar = _scalar_schema(field_.type)
    options: list[JsonObject] = []
    if any(op not in _ARRAY_VALUE_OPS and op not in NULL_OPS for op in ops):
        options.append(scalar)
    if any(op in _ARRAY_VALUE_OPS for op in ops):
        options.append({"type": "array", "items": scalar, "minItems": 1})
    if not options:
        return None
    return {"anyOf": options}


def _condition_schema(field_: Field) -> JsonObject:
    properties: JsonObject = {
        "field": {"enum": [field_.name]},
        "op": {"enum": list(field_.effective_ops)},
    }
    value = _value_schema(field_)
    if value is not None:
        properties["value"] = value
    return {
        "type": "object",
        "properties": properties,
        "required": ["field", "op"],
        "additionalProperties": False,
    }


def _group_schema(key: str, ref: str) -> JsonObject:
    return {
        "type": "object",
        "properties": {key: {"type": "array", "items": {"$ref": ref}, "minItems": 1}},
        "required": [key],
        "additionalProperties": False,
    }


@dataclass(frozen=True)
class Widen:
    """A VCO narrowing of rows unless a top-level sent part tests ``field`` alone.

    ``every``, conditions on ``field`` only, is sent beside such a filter to lift it.
    """

    field: str
    every: Filter


def _probe(field: str, op: Op) -> Condition:
    if op in NULL_OPS:
        return Condition(field=field, op=op)
    if op in LIST_OPS:
        return Condition(field=field, op=op, value=["v"])
    if op == "between":
        return Condition(field=field, op=op, value=[0, 1])
    return Condition(field=field, op=op, value="v")


@dataclass(frozen=True)
class QuickSearch:
    """The request fields a quick search covers, and how its text is sent literally."""

    fields: tuple[str, ...]
    literal: Literal["escape", "native"]
    max_length: int | None = None


@dataclass(frozen=True)
class FilterSpec[W]:
    """The filterable fields of one read method and the form the VCO takes them in."""

    fields: tuple[Field, ...]
    wire: WireForm[W]
    ranked: bool = dataclass_field(default=False, kw_only=True)
    defaults: tuple[Condition, ...] = dataclass_field(default=(), kw_only=True)
    max_sort_keys: int = dataclass_field(default=1, kw_only=True)
    item_type: ItemType | None = dataclass_field(default=None, kw_only=True)
    local_text_when: frozenset[str] = dataclass_field(default=frozenset(), kw_only=True)
    """Fields that make the VCO's ``contains`` and ``not_contains`` case-sensitive when
    a filter or sort names one, so pyvelo applies those conditions instead."""
    text_equality_ignores_case: bool = dataclass_field(default=False, kw_only=True)
    """The VCO's text ``==``, ``!=``, ``in`` and ``not_in`` ignore case, so pyvelo's
    do too; otherwise pyvelo's are exact."""
    text_retested: bool = dataclass_field(default=False, kw_only=True)
    """The VCO's text tests may match rows pyvelo's would not, so pyvelo tests every
    text condition it sends again."""
    text_match_ignores_case: bool = dataclass_field(default=True, kw_only=True)
    """The VCO's ``contains``, ``starts_with`` and their kin ignore case, so pyvelo's
    do too; otherwise pyvelo's are exact."""
    negation_keeps_null: bool = dataclass_field(default=False, kw_only=True)
    """The VCO's ``!=``, ``not_in`` and ``not_*`` text tests keep rows whose value is
    null, so pyvelo's do too."""
    sort_item: SortItemOf | None = dataclass_field(default=None, kw_only=True)
    """Builds one ``sort_by`` item of the request from a VCO sort name and direction."""
    tie_key: SortKey | None = dataclass_field(default=None, kw_only=True)
    """Sent after caller keys not naming it: the VCO pages by the sent keys alone."""
    widen: tuple[Widen, ...] = dataclass_field(default=(), kw_only=True)
    """Sent and reported beside a filter with no top-level condition on their field."""
    default_sort: tuple[SortKey, ...] = dataclass_field(default=(), kw_only=True)
    """Sent when the caller gives no sort; every key is one the VCO sorts."""
    ranks: Mapping[str, str] = dataclass_field(default_factory=dict, kw_only=True)
    """Sort names the VCO ranks by, descending only, sent as the request's ``sort``."""
    quick_search: QuickSearch | None = dataclass_field(default=None, kw_only=True)
    """The text search the VCO offers, with how its text is sent literally."""

    @property
    def ranks_only(self) -> bool:
        """Whether the read only ranks: it has ranks but no filter fields."""
        return bool(self.ranks) and not self.fields

    def __post_init__(self) -> None:
        """Refuse duplicate fields, bad defaults, widenings, sorts or item type."""
        if self.item_type is not None and _attributes(self.item_type) is None:
            raise TypeError(
                f"item_type {self.item_type.__name__} is neither a model nor a "
                f"NamedTuple: its items have no attribute names to filter on"
            )
        self._check_sorts()
        names = [field_.name for field_ in self.fields]
        for name in names:
            if names.count(name) > 1:
                raise FilterError(f"field {name!r} is declared twice")
        for condition in self.defaults:
            self.field(condition.field).check_op(condition.op)
        for widen in self.widen:
            self._check_widen(widen)
        for name in sorted(self.local_text_when):
            _ = self.field(name)
        if self.local_text_when and self.ranked:
            raise FilterError(
                "a ranked read cannot apply text conditions here: the VCO cuts its "
                "top rows first, so rows dropped after the cut would be silently "
                "missing. Declare local_text_when on a read that is not ranked"
            )
        for field_ in self.fields:
            if isinstance(field_.type, IdOf):
                self._check_id_field(field_, field_.type)
            self._check_item_path(field_)
            self._check_vco_only_ops(field_)

    def _check_sorts(self) -> None:
        server_sorted = [f.name for f in self.fields if f.sort == "server"]
        if server_sorted and self.sort_item is None:
            raise FilterError(
                f"fields {listed(server_sorted)} sort on the server, but the spec "
                f"declares no sort_item to carry their keys in the request: the VCO "
                f"would never see them. Declare sort_item"
            )
        if self.ranks and self.max_sort_keys != 1:
            raise FilterError(
                f"max_sort_keys is {self.max_sort_keys} with ranks: the VCO takes a "
                f"rank in place of its sort keys, so the keys after a rank would be "
                f"ignored. Declare max_sort_keys of 1"
            )
        if self.max_sort_keys < 1:
            raise FilterError(
                f"max_sort_keys is {self.max_sort_keys}: a read that takes no sort "
                f"key would silently ignore a caller's sort, so declare at least 1"
            )
        if self.tie_key is not None and self.max_sort_keys <= 1:
            raise FilterError(
                f"max_sort_keys is {self.max_sort_keys} with a tie key: the tie key "
                f"would take every slot the VCO sorts by, so a caller's keys would "
                f"never reach it. Declare max_sort_keys of at least 2"
            )
        if self.tie_key is not None and self.field(self.tie_key.field).sort != "server":
            raise FilterError(
                f"tie key {self.tie_key.field!r} is not a field the VCO sorts: the "
                f"VCO could not take it, so rows tied on the caller's keys would "
                f"repeat or go missing across pages. Declare it with sort='server'"
            )
        self._check_default_sort()

    def _check_widen(self, widen: Widen) -> None:
        if all(f.name != widen.field for f in self.fields):
            raise FilterError(
                f"widen names field {widen.field!r}, which is not declared: no "
                f"condition could name it, so the widening would be sent beside "
                f"every filter. Declared fields: {listed(f.name for f in self.fields)}"
            )
        field_ = self.field(widen.field)
        for condition in iter_conditions(widen.every):
            if condition.field != widen.field:
                raise FilterError(
                    f"the widening of {widen.field!r} tests {condition.field!r}: it "
                    f"would narrow the rows it should lift. Test only "
                    f"{widen.field!r} in it"
                )
            field_.check_op(condition.op)
            if not field_.vco_filters(condition):
                raise FilterError(
                    f"the widening of {widen.field!r} holds a condition the VCO does "
                    f"not filter: it is sent beside the filter, so pyvelo never "
                    f"applies it and it would be misread. Declare widen on a server "
                    f"field, with values it filters"
                )

    def _check_default_sort(self) -> None:
        slots = self.max_sort_keys - int(
            self.tie_key is not None
            and all(key.field != self.tie_key.field for key in self.default_sort)
        )
        if len(self.default_sort) > slots:
            raise FilterError(
                f"default_sort has {len(self.default_sort)} keys but the VCO takes "
                f"{slots} besides any tie key: the rest would be sorted here, which "
                f"a read whose items pyvelo cannot test would refuse. Declare at most "
                f"{slots}"
            )
        for key in self.default_sort:
            if key.field in self.ranks and key.dir == "desc":
                continue
            if self.field(key.field).sort != "server":
                raise FilterError(
                    f"default_sort names {key.field!r}, which the VCO does not sort: "
                    f"every read without a caller sort would be sorted here or "
                    f"refused. Use fields declared with sort='server'"
                )

    def _check_id_field(self, field_: Field, id_type: IdOf[Any]) -> None:
        where = field_.where
        if isinstance(where, Server) and where.vco_name != id_type.vco_field:
            raise FilterError(
                f"field {field_.name!r} is sent as {where.vco_name!r} but its IDs "
                f"resolve to {id_type.vco_field!r}: the VCO would compare the "
                f"resolved values against the wrong field"
            )
        self.native(field_)

    def _check_vco_only_ops(self, field_: Field) -> None:
        if not field_.vco_only or field_.vco_name is None:
            return
        name = field_.vco_name
        uncarried = [
            op for op in field_.effective_ops if not self.wire.carries(_probe(name, op))
        ]
        if uncarried:
            raise FilterError(
                f"field {field_.name!r} is vco_only and takes {listed(uncarried)}, "
                f"which this read's VCO filter does not carry: pyvelo cannot test "
                f"them on the items, so every condition using them would be refused. "
                f"Narrow ops to those the filter carries"
            )

    def _check_item_path(self, field_: Field) -> None:
        if field_.vco_only:
            return
        deque(walk_item_path(field_.name, self.item_type, field_.item_path), maxlen=0)

    def native(self, field_: Field) -> Field:
        """The text field that filters on the value an ``IdOf`` field resolves to."""
        id_type = field_.type
        if not isinstance(id_type, IdOf):
            return field_
        for other in self.fields:
            where = other.where
            wire_name = (
                where.vco_name
                if isinstance(where, Server)
                else where.request_field
                if isinstance(where, Param)
                else None
            )
            if isinstance(other.type, TextType) and wire_name == id_type.vco_field:
                return other
        raise FilterError(
            f"field {field_.name!r} resolves IDs to {id_type.vco_field!r} but no "
            f"text field filters on it: a caller without ids= would have no field to "
            f"use instead. Declare one beside it"
        )

    def field(self, name: str) -> Field:
        """The declared field *name*; refuses an undeclared one, naming the declared."""
        for field_ in self.fields:
            if field_.name == name:
                return field_
        raise FilterError(
            f"no filter field {name!r}: a condition on it would be dropped or "
            f"misread. Declared fields: {listed(f.name for f in self.fields)}"
        )

    def json_schema(self) -> JsonObject:
        """The JSON Schema of a filter on this read, for MCP tools.

        It is its own schema resource (``$id``), so nested groups refer to it by that
        id and still resolve when it is embedded as a property of a larger schema.
        """
        conditions = [_condition_schema(field_) for field_ in self.fields]
        digest = hashlib.sha256(json.dumps(conditions).encode()).hexdigest()
        ref = f"urn:pyvelo:filter:{digest[:16]}"
        return {
            "$id": ref,
            "oneOf": [
                *conditions,
                _group_schema("all", ref),
                _group_schema("any", ref),
            ],
        }

    def quick_search_schema(self) -> JsonObject | None:
        """The JSON Schema of this read's quick search text, or None without one."""
        declared = self.quick_search
        if declared is None:
            return None
        schema: JsonObject = {
            "type": "string",
            "minLength": 1,
            "description": "Text to find in " + ", ".join(declared.fields),
        }
        if declared.max_length is not None:
            schema["maxLength"] = declared.max_length
        return schema
