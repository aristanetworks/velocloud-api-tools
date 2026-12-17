"""Reads of what makes a resource: an edge's identity and profile, a group's entries."""

from collections.abc import Callable
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from typing import Final, NamedTuple, TypedDict, TypeIs

from pydantic import ConfigDict, with_config

from pyvelo.client.models.enterprise.object_group import AddressRuleType
from pyvelo.config.bindings.base import Binding, Names, Read, Unrepresentable
from pyvelo.config.bindings.helpers import typed
from pyvelo.config.flatten import render_value
from pyvelo.config.snapshot import EdgeWire, edge_record_family, vco_name
from pyvelo.core.json import Json, is_dict, is_list
from pyvelo.wire.families import FAMILIES, ignored

_BITS: Final = 32
_ALL_ONES: Final = (1 << _BITS) - 1


class _Licence(TypedDict):
    name: Json


class _EdgeRecord(TypedDict):
    name: Json
    modelNumber: str
    licenses: list[_Licence]


@with_config(ConfigDict(extra="forbid"))
class _Address(TypedDict):
    ip: str
    mask: str | int
    rule_type: AddressRuleType


@with_config(ConfigDict(extra="forbid"))
class _Domain(TypedDict):
    domain: str


@dataclass(frozen=True)
class _Identity:
    profile: str
    model: str
    licence: Json


def edge_family(wire: EdgeWire) -> Read[str]:
    """The edge's device family, or why its model number names none."""
    family = edge_record_family(wire.record)
    if family not in FAMILIES:
        model = str(wire.record.get("modelNumber"))
        return Unrepresentable(f"modelNumber {model!r} is no known family")
    return family


def ignored_family(wire: EdgeWire) -> Unrepresentable | None:
    """Why the edge cannot be read: pyvelo ignores its device family."""
    family = edge_family(wire)
    if isinstance(family, Unrepresentable) or (reason := ignored(family)) is None:
        return None
    return Unrepresentable(reason)


def _identity(wire: EdgeWire) -> Read[_Identity]:
    label = f"edge {wire.record.get('name')!r}"
    record = typed(label, wire.record, _EdgeRecord)
    if isinstance(record, Unrepresentable):
        return record
    if wire.profile is None:
        return Unrepresentable(f"{label}: has no profile")
    family = edge_family(wire)
    if isinstance(family, Unrepresentable):
        return Unrepresentable(f"{label}: {family.reason}")
    licences = [licence["name"] for licence in record["licenses"]]
    if len(licences) > 1:
        return Unrepresentable(
            f"{label}: licenses {', '.join(map(repr, licences))}; the files state one"
        )
    return _Identity(
        vco_name(wire.profile.record), family, licences[0] if licences else None
    )


def _identity_part[T](
    part: Callable[[_Identity], T],
) -> Callable[[EdgeWire, Names], Read[T]]:
    def get(wire: EdgeWire, names: Names) -> Read[T]:
        del names
        identity = _identity(wire)
        return identity if isinstance(identity, Unrepresentable) else part(identity)

    return get


EDGE_PROFILE: Final = Binding[EdgeWire, str | None](
    "profile", _identity_part(lambda identity: identity.profile), "record"
)
EDGE_MODEL: Final = Binding[EdgeWire, str | None](
    "model", _identity_part(lambda identity: identity.model), "record"
)
EDGE_LICENCE: Final = Binding[EdgeWire, Json](
    "licence", _identity_part(lambda identity: identity.licence), "record"
)


class GroupEntries(NamedTuple):
    """An address group's stored data rows by kind, each in stored order."""

    addresses: list[Json]
    domains: list[dict[str, Json]]


def is_domain_entry(value: Json) -> TypeIs[dict[str, Json]]:
    """Whether an address group data row is a domain entry (an object with domain)."""
    return is_dict(value) and "domain" in value


def split_entries(row: dict[str, Json]) -> Read[GroupEntries]:
    """The address group's data rows: domain rows, and every other row as an address."""
    data = row.get("data")
    if not is_list(data):
        return Unrepresentable(
            f"{_group_label(row)}: data is {data!r}, not a list of entries"
        )
    entries = GroupEntries([], [])
    for value in data:
        if is_domain_entry(value):
            entries.domains.append(value)
        else:
            entries.addresses.append(value)
    return entries


def _group_label(row: dict[str, Json]) -> str:
    return f"address group {row['name']!r}"


def _mask_length(mask: str | int) -> Read[int]:
    text = str(mask)
    if text.isdecimal() and str(int(text)) == text and int(text) <= _BITS:
        return int(text)
    try:
        hosts = ~int(IPv4Address(text)) & _ALL_ONES
    except ValueError:
        return Unrepresentable(f"{text} is no IPv4 netmask or prefix length")
    if hosts & (hosts + 1):
        return Unrepresentable("a non-contiguous mask is not a supported form")
    return _BITS - hosts.bit_length()


def _prefix(label: str, value: Json) -> Read[IPv4Network]:
    if not is_dict(value):
        return Unrepresentable(f"{label} entry {render_value(value)}: not an object")
    at = f"{label} entry {value.get('ip')}/{value.get('mask')}"
    entry = typed(at, value, _Address)
    if isinstance(entry, Unrepresentable):
        return entry
    try:
        ip = IPv4Address(entry["ip"])
    except ValueError:
        return Unrepresentable(f"{at}: {entry['ip']} is no IPv4 address")
    length = _mask_length(entry["mask"])
    if isinstance(length, Unrepresentable):
        return Unrepresentable(f"{at}: {length.reason}")
    return IPv4Network((ip, length), strict=False)


def _domain(label: str, value: dict[str, Json]) -> Read[str]:
    at = f"{label} entry {render_value(value.get('domain'))}"
    entry = typed(at, value, _Domain)
    return entry if isinstance(entry, Unrepresentable) else entry["domain"]


def _entries[E: Json, T: (IPv4Network, str)](
    row: dict[str, Json],
    kind: Callable[[GroupEntries], list[E]],
    parse: Callable[[str, E], Read[T]],
) -> Read[tuple[T, ...]]:
    entries = split_entries(row)
    if isinstance(entries, Unrepresentable):
        return entries
    found: list[T] = []
    for value in kind(entries):
        parsed = parse(_group_label(row), value)
        if isinstance(parsed, Unrepresentable):
            return parsed
        found.append(parsed)
    return tuple(sorted(found))


def address_group_prefixes(row: dict[str, Json]) -> Read[tuple[IPv4Network, ...]]:
    """An address group's prefixes: each address row's network, host bits cleared."""
    found = _entries(row, lambda entries: entries.addresses, _prefix)
    if isinstance(found, Unrepresentable):
        return found
    if repeated := sorted({prefix for prefix in found if found.count(prefix) > 1}):
        return Unrepresentable(
            f"{_group_label(row)}: more than one stored entry reads as"
            f" {', '.join(map(str, repeated))}"
        )
    return found


def address_group_domains(row: dict[str, Json]) -> Read[tuple[str, ...]]:
    """An address group's domains, from its domain rows."""
    return _entries(row, lambda entries: entries.domains, _domain)


def _by_row[T](
    read: Callable[[dict[str, Json]], Read[T]],
) -> Callable[[dict[str, Json], Names], Read[T]]:
    def get(row: dict[str, Json], names: Names) -> Read[T]:
        del names
        return read(row)

    return get


ADDRESS_GROUP_PREFIXES: Final = Binding[dict[str, Json], tuple[IPv4Network, ...]](
    "prefixes", _by_row(address_group_prefixes), "object"
)
ADDRESS_GROUP_DOMAINS: Final = Binding[dict[str, Json], tuple[str, ...]](
    "domains", _by_row(address_group_domains), "object"
)
