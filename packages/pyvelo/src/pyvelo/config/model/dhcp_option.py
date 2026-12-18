"""The DHCP options a VLAN's server hands out, checked against pyvelo's catalog.

A code in the catalog takes its kind as `type`, which may be left out; any other
code states the VCO type its value is stored as.
"""

import re
from ipaddress import AddressValueError, IPv4Address
from typing import Annotated, Final, Literal, get_args

from pydantic import (
    AfterValidator,
    BeforeValidator,
    Field,
    StrictBool,
    StrictInt,
    TypeAdapter,
    ValidationError,
    ValidatorFunctionWrapHandler,
    WrapValidator,
)
from pydantic_core import ErrorDetails

from pyvelo.config.flatten import render_path
from pyvelo.config.model.common import UserModel, is_domain_name, refuse, repeated
from pyvelo.core.json import is_dict, is_list, whole
from pyvelo.wire.dhcp_options import (
    CUSTOM_INTEGER_KINDS,
    DHCP_OPTION_TYPES,
    INTEGER_WIDTHS,
    CatalogOption,
    IntegerKind,
    RefusedOption,
    catalog_option,
    dhcp_catalog,
)

__all__ = [
    "DHCP_OPTION_ADAPTER",
    "DhcpAddressOption",
    "DhcpAddressesOption",
    "DhcpDomainOption",
    "DhcpFlagOption",
    "DhcpNamesOption",
    "DhcpNumberOption",
    "DhcpOption",
    "DhcpOptions",
    "DhcpTextOption",
]

type _DhcpOptionCode = Annotated[int, Field(ge=1, le=254)]

_HEX_OCTETS: Final = re.compile(r"[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2})*")


class _DhcpOptionBase(UserModel):
    code: _DhcpOptionCode
    """The DHCP option code, 1 to 254."""


class DhcpAddressesOption(_DhcpOptionBase):
    """A DHCP option whose value is a list of IPv4 addresses."""

    type: Literal["addresses", "ipv4"]
    """addresses for a catalog code, ipv4 for any other."""
    value: Annotated[tuple[IPv4Address, ...], Field(min_length=1)]
    """The addresses, one or more."""


class DhcpAddressOption(_DhcpOptionBase):
    """A catalog DHCP option whose value is one IPv4 address."""

    type: Literal["address"]
    """Always address."""
    value: IPv4Address
    """The address."""


class DhcpNamesOption(_DhcpOptionBase):
    """A DHCP option whose value is a list of names."""

    type: Literal["domains", "name", "dnssearchname"]
    """domains for a catalog code; name or dnssearchname for any other."""
    value: Annotated[tuple[str, ...], Field(min_length=1)]
    """The names, one or more; domain names for a catalog code."""


class DhcpDomainOption(_DhcpOptionBase):
    """A catalog DHCP option whose value is one domain name."""

    type: Literal["domain"]
    """Always domain."""
    value: str
    """The domain name, such as example.net."""


class DhcpNumberOption(_DhcpOptionBase):
    """A DHCP option whose value is a whole number."""

    type: Literal[IntegerKind, "int", "number"]
    """uint8, uint16, uint32 or int32 for a catalog code; else int or number."""
    value: StrictInt
    """The number: in the catalog code's range; else within int32 or uint32."""


class DhcpFlagOption(_DhcpOptionBase):
    """A catalog DHCP option that is on or off."""

    type: Literal["flag"]
    """Always flag."""
    value: StrictBool
    """Whether the option is on."""


class DhcpTextOption(_DhcpOptionBase):
    """A DHCP option whose value is text or bytes."""

    type: Literal["text", "bytes"]
    """text, or bytes for colon-separated hex such as 0a:0b:0c."""
    value: str
    """The text, not empty, printable for a catalog code; or hex octets."""


_OptionKinds = (
    DhcpAddressesOption
    | DhcpAddressOption
    | DhcpNamesOption
    | DhcpDomainOption
    | DhcpNumberOption
    | DhcpFlagOption
    | DhcpTextOption
)


def _domain_problem(name: str) -> str | None:
    return None if is_domain_name(name) else f"{name!r} is not a domain name"


def _allowed_text(allowed: range | tuple[int, ...]) -> str:
    if isinstance(allowed, range):
        return f"within {allowed.start} to {allowed.stop - 1}"
    return f"one of {', '.join(map(str, allowed))}"


def _number_allowed(
    option: DhcpNumberOption, known: CatalogOption | None
) -> range | tuple[int, ...]:
    if known is not None and known.allowed is not None:
        return known.allowed
    match option.type:
        case "int" | "number":
            return INTEGER_WIDTHS[CUSTOM_INTEGER_KINDS[option.type]]
        case kind:
            return INTEGER_WIDTHS[kind]


def _number_problem(
    option: DhcpNumberOption, known: CatalogOption | None
) -> str | None:
    allowed = _number_allowed(option, known)
    if option.value in allowed:
        return None
    return f"{option.value} is not {_allowed_text(allowed)}"


def _text_problem(option: DhcpTextOption, known: CatalogOption | None) -> str | None:
    if option.type == "bytes":
        if _HEX_OCTETS.fullmatch(option.value):
            return None
        return f"{option.value!r} is not hex octets such as 0a:0b:0c"
    if not option.value:
        return "the text is empty"
    if known is not None and not option.value.isprintable():
        return f"{option.value!r} is not printable text"
    return None


def _value_problem(option: _OptionKinds, known: CatalogOption | None) -> str | None:
    match option:
        case DhcpNamesOption(type="domains"):
            return next(filter(None, map(_domain_problem, option.value)), None)
        case DhcpNamesOption():
            return "a name is empty" if "" in option.value else None
        case DhcpDomainOption():
            return _domain_problem(option.value)
        case DhcpNumberOption():
            return _number_problem(option, known)
        case DhcpTextOption():
            return _text_problem(option, known)
        case DhcpAddressesOption() | DhcpAddressOption() | DhcpFlagOption():
            return None


def _stated_catalog_option(code: int, stated: str | None) -> CatalogOption | None:
    """The catalog's option *code*, None outside it; refuses a type unlike its kind."""
    match dhcp_catalog().get(code):
        case RefusedOption() as refused:
            raise ValueError(f"{refused.name}: {refused.reason}")
        case CatalogOption() as known if stated not in {None, known.kind}:
            raise ValueError(f"{known.name}; its type is {known.kind}, not {stated}")
        case CatalogOption() as known:
            return known
        case None if stated not in DHCP_OPTION_TYPES:
            listed = ", ".join(DHCP_OPTION_TYPES)
            raise ValueError(
                "not in pyvelo's catalog;"
                f" state its type as one the VCO stores: {listed}"
            )
        case None:
            return None


def _checked(option: _OptionKinds) -> _OptionKinds:
    known = _stated_catalog_option(option.code, option.type)
    if (problem := _value_problem(option, known)) is not None:
        raise ValueError(problem)
    return option


def _with_catalog_kind(data: object) -> object:
    if not is_dict(data) or (code := whole(data.get("code"))) is None:
        return data
    stated = data.get("type")
    if stated is not None and not isinstance(stated, str):
        return data
    known = _stated_catalog_option(code, stated)
    if known is None or stated is not None:
        return data
    return data | {"type": known.kind}


_ADDRESS_KINDS: Final = frozenset(
    kind
    for model in (DhcpAddressesOption, DhcpAddressOption)
    for kind in get_args(model.model_fields["type"].annotation)
)


def _addresses_parse(data: object) -> object:
    if not is_dict(data) or data.get("type") not in _ADDRESS_KINDS:
        return data
    value = data.get("value")
    for item in value if is_list(value) else [value]:
        if isinstance(item, str):
            try:
                _ = IPv4Address(item)
            except AddressValueError as error:
                raise ValueError(f"{item!r} is not an IPv4 address") from error
    return data


_TAGS: Final = frozenset(
    tag
    for model in get_args(_OptionKinds)
    for tag in get_args(model.model_fields["type"].annotation)
)


def _named(code: int, error: ErrorDetails) -> str:
    loc = tuple(str(part) for part in error["loc"])
    path = loc[1:] if loc[:1] and loc[0] in _TAGS else loc
    message = error["msg"].removeprefix("Value error, ")
    where = f"{render_path(path)}: " if path else ""
    return f"option {code}: {where}{message}"


def _naming_the_code(
    data: object, handler: ValidatorFunctionWrapHandler
) -> _OptionKinds:
    try:
        return handler(data)
    except ValidationError as error:
        code = whole(data.get("code")) if is_dict(data) else None
        if code is None:
            raise
        refuse([((), _named(code, item)) for item in error.errors(include_url=False)])
        raise


class _UntypedCatalogOption(UserModel):
    """A catalog DHCP option with its type left out; it takes the code's kind."""

    code: Annotated[
        int,
        Field(
            json_schema_extra={
                "enum": [code for code in dhcp_catalog() if catalog_option(code)]
            }
        ),
    ]
    """A DHCP option code in pyvelo's catalog."""
    value: tuple[IPv4Address, ...] | IPv4Address | tuple[str, ...] | int | bool | str
    """The value, as the code's kind takes it."""


# Before and wrap validators run last-declared first: the code is named on every
# problem, then the catalog kind is filled in.
type DhcpOption = Annotated[
    _OptionKinds,
    Field(discriminator="type"),
    BeforeValidator(_addresses_parse),
    BeforeValidator(_with_catalog_kind),
    AfterValidator(_checked),
    WrapValidator(
        _naming_the_code,
        json_schema_input_type=Annotated[_OptionKinds, Field(discriminator="type")]
        | _UntypedCatalogOption,
    ),
]


DHCP_OPTION_ADAPTER: Final = TypeAdapter[DhcpOption](DhcpOption)
"""Builds a DHCP option from its fields."""


def _unique_codes(options: tuple[DhcpOption, ...]) -> tuple[DhcpOption, ...]:
    if codes := repeated(option.code for option in options):
        listed = ", ".join(map(str, codes))
        raise ValueError(
            f"option codes listed more than once: {listed}; list each once"
        )
    return options


type DhcpOptions = Annotated[tuple[DhcpOption, ...], AfterValidator(_unique_codes)]
"""A DHCP server's options, in order; each code once."""
