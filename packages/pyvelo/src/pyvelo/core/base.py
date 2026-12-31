"""``VcoModel``, the base class of every model, and utility types."""

from __future__ import annotations

import datetime as dt
import re
import sys
from enum import IntEnum
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    Final,
    Protocol,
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

from .fields import apply_vco_markers

if TYPE_CHECKING:
    from collections.abc import (
        Callable,
        Collection,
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
    """Put ``PaginatedResult[Item]`` and the like in their module, by that name.

    Pickle looks a class up there, and nothing else holds a parametrized one.
    """
    metadata = cls.__pydantic_generic_metadata__
    if metadata["origin"] is None or metadata["parameters"]:
        return
    module = sys.modules.get(cls.__module__)
    if module is not None:
        _ = module.__dict__.setdefault(cls.__qualname__, cls)


class VcoModel(BaseModel):
    """The base of every VCO model: python field names, camelCase on the wire.

    A model validates by either name and dumps by alias.
    """

    model_config: ClassVar[ConfigDict] = ConfigDict(
        alias_generator=to_camel,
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


class VcoRequest(VcoModel, extra="forbid", validate_assignment=True):
    """The base of every request the client sends.

    It refuses a field it lacks, and checks a field that is set later as well.
    """


def wire_name(model: type[VcoModel], name: str) -> str:
    """The JSON key field *name* of *model* is written under.

    Raises ``ValueError`` if *model* has no field of that name.
    """
    field_info = model.model_fields.get(name)
    if field_info is None:
        raise ValueError(f"{model.__name__} has no field '{name}'")
    return _field_alias(field_info, name)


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
