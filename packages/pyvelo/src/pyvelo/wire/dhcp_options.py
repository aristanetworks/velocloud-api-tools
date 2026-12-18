"""pyvelo's catalog of DHCP options, and the VCO types it writes them as.

Legend:
- type: how the VCO stores an option's value (`ipv4`, `name`, ...).
- kind: what a catalog option's value is in files (`addresses`, `uint16`, ...).
- tag: what a file states as an option's type: a kind, or a type for a code
  outside the catalog.
- preset: one of the UI's options; the VCO stores its definition as metaData.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from typing import Final, Literal, TypeIs, get_args

from pyvelo.core.json import Json, is_dict, is_list, whole
from pyvelo.wire import resource_json

_Ipv4Type = Literal["ipv4"]
_NameTypes = Literal["name", "dnssearchname"]
_IntegerTypes = Literal["int", "number"]
_AddressesKind = Literal["addresses"]
_DomainsKind = Literal["domains"]
IntegerKind = Literal["uint8", "uint16", "uint32", "int32"]

AddressesTag = Literal[_AddressesKind, _Ipv4Type]
AddressTag = Literal["address"]
NamesTag = Literal[_DomainsKind, _NameTypes]
DomainTag = Literal["domain"]
NumberTag = Literal[IntegerKind, _IntegerTypes]
FlagTag = Literal["flag"]
TextTag = Literal["text", "bytes"]

DhcpOptionType = Literal[_Ipv4Type, _NameTypes, _IntegerTypes, TextTag]
DhcpOptionKind = Literal[
    _AddressesKind, AddressTag, DomainTag, _DomainsKind, TextTag, FlagTag, IntegerKind
]
DhcpOptionTag = Literal[
    AddressesTag, AddressTag, NamesTag, DomainTag, NumberTag, FlagTag, TextTag
]
Refusal = Literal["dropped", "exchange"]

_RESOURCE: Final = "dhcp_options.json"
DHCP_OPTION_TYPES: Final[tuple[DhcpOptionType, ...]] = get_args(DhcpOptionType)
_KINDS: Final[tuple[DhcpOptionKind, ...]] = get_args(DhcpOptionKind)
_REASONS: Final[Mapping[Refusal, str]] = {
    "dropped": "the Edge drops it",
    "exchange": "set by the DHCP exchange",
}


@dataclass(frozen=True, slots=True, kw_only=True)
class OptionTag:
    """How an option stated with one tag is checked, read and stored."""

    wire_type: DhcpOptionType
    """The type the VCO stores the value as; a preset may state its own."""
    integers: range | None = None
    """The values a whole-number tag holds; None for other tags."""
    one_item: bool = False
    """The value is one item, stored as a one-item list."""
    addresses: bool = False
    """The value is IPv4 addresses."""
    flag: bool = False
    """The value is on or off, stored as 1 or 0."""


_INT32: Final = range(-(2**31) + 1, 2**31)
"""The VCO's int refuses -2**31."""
_UINT32: Final = range(2**32)
OPTION_TAGS: Final[Mapping[DhcpOptionTag, OptionTag]] = {
    "addresses": OptionTag(wire_type="ipv4", addresses=True),
    "ipv4": OptionTag(wire_type="ipv4", addresses=True),
    "address": OptionTag(wire_type="ipv4", addresses=True, one_item=True),
    "domains": OptionTag(wire_type="dnssearchname"),
    "name": OptionTag(wire_type="name"),
    "dnssearchname": OptionTag(wire_type="dnssearchname"),
    "domain": OptionTag(wire_type="name", one_item=True),
    "uint8": OptionTag(wire_type="number", integers=range(2**8)),
    "uint16": OptionTag(wire_type="number", integers=range(2**16)),
    "uint32": OptionTag(wire_type="number", integers=_UINT32),
    "int32": OptionTag(wire_type="number", integers=_INT32),
    "int": OptionTag(wire_type="int", integers=_INT32),
    "number": OptionTag(wire_type="number", integers=_UINT32),
    "flag": OptionTag(wire_type="number", flag=True),
    "text": OptionTag(wire_type="text"),
    "bytes": OptionTag(wire_type="bytes"),
}
"""Every tag's rules; a code outside the catalog stated as int or number holds
an int32 or a uint32."""


@dataclass(frozen=True, slots=True)
class CatalogOption:
    """An option pyvelo knows: what its value is and how the VCO stores it."""

    name: str
    kind: DhcpOptionKind
    wire_type: DhcpOptionType
    meta_data: Mapping[str, Json] | None
    """A preset's definition, stored as its metaData; None for other options."""
    allowed: range | tuple[int, ...] | None
    """The values an integer kind takes; None for other kinds."""


@dataclass(frozen=True, slots=True)
class RefusedOption:
    """An option pyvelo refuses, and why."""

    name: str
    reason: str


def _is_kind(value: Json) -> TypeIs[DhcpOptionKind]:
    return value in _KINDS


def is_dhcp_option_type(value: Json) -> TypeIs[DhcpOptionType]:
    """*value* is one of the types the VCO stores an option's value as."""
    return value in DHCP_OPTION_TYPES


def is_option_tag(value: object) -> TypeIs[DhcpOptionTag]:
    """*value* is a tag a file may state as an option's type."""
    return value in OPTION_TAGS


def _is_refusal(value: Json) -> TypeIs[Refusal]:
    return value in _REASONS


def _integers(value: Json) -> tuple[int, ...] | None:
    if not is_list(value):
        return None
    numbers = tuple(n for item in value if (n := whole(item)) is not None)
    return numbers if len(numbers) == len(value) else None


def _malformed(code: str, why: str) -> ValueError:
    return ValueError(f"{_RESOURCE}: option {code} {why}")


def _allowed(
    code: str, kind: DhcpOptionKind, line: Mapping[str, Json]
) -> range | tuple[int, ...] | None:
    stated = {"range", "values"} & line.keys()
    width = OPTION_TAGS[kind].integers
    if width is None:
        if stated:
            raise _malformed(code, f"states {', '.join(sorted(stated))} on a {kind}")
        return None
    match _integers(line.get("range")), _integers(line.get("values")):
        case (low, high), None if low in width and high in width and low <= high:
            return range(low, high + 1)
        case None, (_, *_) as values if all(value in width for value in values):
            return values
        case None, None if not stated:
            return width
        case _:
            raise _malformed(code, f"has a range or values outside its {kind}")


def _refused(name: Json, line: Mapping[str, Json]) -> RefusedOption | None:
    refusal, hint = line.get("refused"), line.get("hint", "")
    if not isinstance(name, str) or not _is_refusal(refusal):
        return None
    reason = _REASONS[refusal]
    return RefusedOption(
        name, f"{reason}; {hint}" if isinstance(hint, str) and hint else reason
    )


def _entry(code: str, line: Json) -> CatalogOption | RefusedOption:
    if not is_dict(line):
        raise _malformed(code, "is not an object")
    meta, kind = line.get("metaData"), line.get("kind")
    name = meta.get("name") if is_dict(meta) else line.get("name")
    if "refused" in line:
        if "kind" in line or (refused := _refused(name, line)) is None:
            raise _malformed(code, "is refused but states a kind, or no name or reason")
        return refused
    if not _is_kind(kind) or not isinstance(name, str):
        raise _malformed(code, "has no name or a kind pyvelo lacks")
    allowed = _allowed(code, kind, line)
    if meta is None:
        return CatalogOption(name, kind, OPTION_TAGS[kind].wire_type, None, allowed)
    if (
        is_dict(meta)
        and meta.get("option") == int(code)
        and is_dhcp_option_type(stored := meta.get("dataType"))
    ):
        return CatalogOption(name, kind, stored, meta, allowed)
    raise _malformed(code, "has metaData that is not a preset's")


@cache
def dhcp_catalog() -> Mapping[int, CatalogOption | RefusedOption]:
    """The DHCP options pyvelo knows, by code; any other code is not in the catalog."""
    loaded = resource_json(_RESOURCE)
    if not is_dict(loaded):
        raise ValueError(f"{_RESOURCE} is not an object")
    return {int(code): _entry(code, line) for code, line in loaded.items()}


def catalog_option(code: int) -> CatalogOption | None:
    """The catalog's option *code*, or None if it is refused or not in the catalog."""
    known = dhcp_catalog().get(code)
    return known if isinstance(known, CatalogOption) else None


def catalog_codes() -> tuple[int, ...]:
    """The codes of the catalog's options pyvelo takes, refused ones left out."""
    return tuple(code for code in dhcp_catalog() if catalog_option(code) is not None)
