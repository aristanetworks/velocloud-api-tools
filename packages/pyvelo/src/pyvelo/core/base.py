"""``VcoModelBase``, the helpers that read a model's fields, and utility types."""

from __future__ import annotations

import datetime as dt
import functools
import re
import sys
import types
from enum import IntEnum
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    Final,
    Protocol,
    TypeIs,
    Union,  # pyright: ignore[reportDeprecated]
    get_args,
    get_origin,
    override,
)

from pydantic import (
    MISSING,
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
)
from pydantic.alias_generators import to_camel

from .field_kind import field_kind
from .fields import apply_vco_markers

if TYPE_CHECKING:
    from collections.abc import (
        Callable,
        Collection,
        Mapping,
    )

    from pydantic.fields import FieldInfo


_HEX_OCTET: Final = "[0-9A-Fa-f]{2}"
MAC_ADDRESS: Final = re.compile(rf"^{_HEX_OCTET}(:{_HEX_OCTET}){{5}}$")
"""A MAC address: six colon-separated hex octets, such as 00:00:5e:00:53:01."""
HEX_OCTETS: Final = re.compile(rf"{_HEX_OCTET}(:{_HEX_OCTET})*")
"""One or more colon-separated hex octets, such as 0a:0b:0c."""

type JsonObject = dict[str, object]
"""A JSON object."""


class IdentityLookup(Protocol):
    """What finds a loaded identity by one of its IDs.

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


def aware_time(value: object) -> dt.datetime | None:
    """The time an ISO 8601 string with an offset names, else None."""
    if not isinstance(value, str):
        return None
    try:
        parsed = dt.datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _is_vco_model_type(tp: object) -> TypeIs[type[VcoModelBase]]:
    return isinstance(tp, type) and issubclass(tp, VcoModelBase)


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
# VcoModelBase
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


class VcoModelBase(BaseModel):
    """The base of every VCO model: python field names, camelCase on the wire.

    A model validates by either name and dumps by alias.
    Models derive from ``model.VcoModel``.
    """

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
        cls._alias_map.cache_clear()
        apply_vco_markers(cls)

    @classmethod
    @functools.cache
    def _alias_map(cls) -> dict[str, str]:
        """Map each accepted input key to its python field name. Cached per class.

        Accepted keys: the python name, its aliases, and its camelCase form.
        """
        return _field_names_by_key(cls.model_fields)


# ---------------------------------------------------------------------------
# Annotation introspection
# ---------------------------------------------------------------------------

_UNION_ORIGINS = (Union, types.UnionType)  # pyright: ignore[reportDeprecated]


def _unwrap_annotated(tp: object) -> object:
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
    return field_kind(fi).inner_type


def _field_names_by_key(fields: Mapping[str, FieldInfo]) -> dict[str, str]:
    """Map each input key that names one of *fields* to its python name.

    The keys: the python name, its aliases, and its camelCase form.
    """
    names: dict[str, str] = {}
    for python_name, fi in fields.items():
        names[python_name] = python_name
        if fi.serialization_alias:
            names[fi.serialization_alias] = python_name
        if isinstance(fi.validation_alias, str):
            names[fi.validation_alias] = python_name
        names[to_camel(python_name)] = python_name
    return names


def wire_name(model: type[VcoModelBase], name: str) -> str:
    """The JSON key field *name* of *model* is written under.

    Raises ``ValueError`` if *model* has no field of that name.
    """
    field_info = model.model_fields.get(name)
    if field_info is None:
        raise ValueError(f"{model.__name__} has no field '{name}'")
    return _field_alias(field_info, name)


def python_name(model: type[VcoModelBase], key: str) -> str | None:
    """The python name of the field of *model* that *key* names, or None.

    *key* is any key a model accepts for a field: its python name, an alias,
    or its camelCase form. This is the mapping *model* has (``_alias_map``).
    """
    return model._alias_map().get(key)  # pyright: ignore[reportPrivateUsage]


def field_models(field_info: FieldInfo) -> tuple[type[VcoModelBase], ...]:
    """Every ``VcoModel`` class the value of a field can hold, in the order written.

    The field's own class, the classes of the items of a list, the classes of
    the values of a map and the variants of a union, each once. ``MISSING``,
    ``None`` and plain types add nothing, so a field of plain values gives an
    empty tuple.
    """
    found: dict[type[VcoModelBase], None] = {}
    _collect_models(_held_type(field_info), found)
    return tuple(found)


def _collect_models(annotation: object, found: dict[type[VcoModelBase], None]) -> None:
    """Add to *found* the ``VcoModel`` classes *annotation* is made of, in order."""
    annotation = _unwrap_annotated(annotation)
    if _is_vco_model_type(annotation):
        _ = found.setdefault(annotation)
    elif get_origin(annotation) in (*_UNION_ORIGINS, list, dict, tuple):
        for member in get_args(annotation):
            _collect_models(member, found)


# ---------------------------------------------------------------------------
# Utility types
# ---------------------------------------------------------------------------


class Tinyint(IntEnum):
    """A VCO flag sent as 0 or 1."""

    ZERO = 0
    ONE = 1


EPOCH: Final[dt.datetime] = dt.datetime.fromtimestamp(0, dt.UTC)


def check_time_is_never(timestamp: object) -> object:
    """Map VCO's "never" timestamp (``0000-00-00 00:00:00``) to the Unix epoch."""
    if isinstance(timestamp, str) and timestamp.startswith("0000-00-00 00:00:00"):
        return EPOCH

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


def missing_or[T, D](value: T | MISSING, default: D) -> T | D:  # ty: ignore[invalid-type-form]
    """Return *value* unless it is MISSING, in which case return *default*."""
    return default if value is MISSING else value


value_or = missing_or
"""Alias of :func:`missing_or`."""


def missing_if_none[T](value: T | None) -> T | MISSING:  # ty: ignore[invalid-type-form]
    """Return *value* unless it is None, in which case return MISSING."""
    return MISSING if value is None else value


@functools.cache
def models_below(model_cls: type[VcoModelBase]) -> tuple[type[VcoModelBase], ...]:
    """*model_cls* and every model class a model of it can hold, at any depth.

    *model_cls* comes first, and each class once. The classes are read from
    the declared field types (``field_models``: through ``Annotated``, unions,
    ``list``, ``dict`` and ``tuple``), so a subclass that adds a field below a
    field declared with a class that has none is not found. Computed once per
    class.
    """
    found: dict[type[VcoModelBase], None] = {}
    pending = [model_cls]
    while pending:
        current = pending.pop()
        if current in found:
            continue
        found[current] = None
        for field_info in current.model_fields.values():
            pending.extend(field_models(field_info))
    return tuple(found)


def can_hold_field(
    model_cls: type[VcoModelBase], marked: Callable[[FieldInfo], bool]
) -> bool:
    """Whether a model of *model_cls*, or one below it, has a field *marked* accepts.

    The model below may be at any depth.
    """
    return any(
        marked(field_info)
        for below in models_below(model_cls)
        for field_info in below.model_fields.values()
    )
