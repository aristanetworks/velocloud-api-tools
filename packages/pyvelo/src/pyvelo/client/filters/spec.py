"""What a read method lets a caller filter on, and where each field is filtered.

A ``FilterSpec`` is declared once per method. It checks a caller's filter and gives the
MCP filter schema. Each ``Field`` has a pyvelo name (a frame column), a value type and a
where-kind.

Value types, with the operators each allows by default (``Field.ops`` narrows them to
what the VCO honours):

| type | value | default operators |
| --- | --- | --- |
| ``Text`` | string | equality and list tests, the text matches, null tests |
| ``Number`` | number | equality, list and order tests, ``between``, null tests |
| ``Date`` | ISO 8601 string | as ``Number`` |
| ``Bool`` | true or false | ``==`` ``!=`` ``in`` ``not_in`` |
| ``EnumOf(E)`` | a value of the enum ``E``, or a name with ``by_name`` | as ``Bool`` |
| ``IdOf(...)`` | integer pyvelo ID, resolved through ``ids`` | as ``Bool`` |

Where-kinds, which say how a condition on the field reaches the rows:

| where | built by | meaning |
| --- | --- | --- |
| server | ``server(vco_name)`` | a condition in the VCO's filter object |
| param | ``param(request_field)`` | a request field of the call, such as IDs |
| client | ``client(accessor)`` | tested here on each item, by dotted attribute path |
"""

import hashlib
import json
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from enum import Enum
from typing import Any, Final, Literal, Protocol

from pydantic import BaseModel

from pyvelo.core.base import JsonObject
from pyvelo.core.filters import LIST_OPS, NULL_OPS, Condition, Filter, Op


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


@dataclass(frozen=True)
class TextType:
    """Free text."""


@dataclass(frozen=True)
class NumberType:
    """A number."""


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
Bool: Final = BoolType()
Date: Final = DateType()

_EQUALITY: Final[tuple[Op, ...]] = ("==", "!=", "in", "not_in")
_TEXT_OPS: Final[tuple[Op, ...]] = (
    *_EQUALITY,
    "contains",
    "not_contains",
    "starts_with",
    "not_starts_with",
    "ends_with",
    "not_ends_with",
    "is_null",
    "is_not_null",
)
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
    """Filtered by a request field of the call."""

    request_field: str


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


def param(request_field: str) -> Param:
    """A field filtered through the request field *request_field*."""
    return Param(_named("param", request_field))


def client(accessor: str) -> Client:
    """A field tested on each returned item at the dotted path *accessor*."""
    return Client(_named("client", accessor))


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

    def __post_init__(self) -> None:
        """Refuse operators the type does not allow and a server sort with no name."""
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


def _scalar_schema(type_: ValueType) -> JsonObject:
    if isinstance(type_, TextType):
        return {"type": "string"}
    if isinstance(type_, NumberType):
        return {"type": "number"}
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
class FilterSpec[W]:
    """The filterable fields of one read method and the form the VCO takes them in."""

    fields: tuple[Field, ...]
    wire: WireForm[W]
    ranked: bool = dataclass_field(default=False, kw_only=True)
    defaults: tuple[Condition, ...] = dataclass_field(default=(), kw_only=True)
    max_sort_keys: int = dataclass_field(default=1, kw_only=True)
    item_type: type[BaseModel] | None = dataclass_field(default=None, kw_only=True)
    local_text_when: frozenset[str] = dataclass_field(default=frozenset(), kw_only=True)
    """Fields that make the VCO's ``contains`` and ``not_contains`` case-sensitive when
    a filter or sort names one, so pyvelo applies those conditions instead."""

    def __post_init__(self) -> None:
        """Refuse duplicate fields and defaults the fields do not take."""
        if self.max_sort_keys < 1:
            raise FilterError(
                f"max_sort_keys is {self.max_sort_keys}: a read that takes no sort "
                f"key would silently ignore a caller's sort, so declare at least 1"
            )
        names = [field_.name for field_ in self.fields]
        for name in names:
            if names.count(name) > 1:
                raise FilterError(f"field {name!r} is declared twice")
        for condition in self.defaults:
            self.field(condition.field).check_op(condition.op)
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

    def _check_id_field(self, field_: Field, id_type: IdOf[Any]) -> None:
        where = field_.where
        if isinstance(where, Server) and where.vco_name != id_type.vco_field:
            raise FilterError(
                f"field {field_.name!r} is sent as {where.vco_name!r} but its IDs "
                f"resolve to {id_type.vco_field!r}: the VCO would compare the "
                f"resolved values against the wrong field"
            )
        self.native(field_)

    def _check_item_path(self, field_: Field) -> None:
        if self.item_type is None:
            return
        model_fields = self.item_type.model_fields
        head = field_.item_path.split(".")[0]
        if head not in model_fields:
            raise FilterError(
                f"field {field_.name!r} reads {field_.item_path!r} on each item, but "
                f"the items have no {head!r}: tested here it would match nothing. "
                f"Item attributes: {listed(model_fields)}"
            )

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
