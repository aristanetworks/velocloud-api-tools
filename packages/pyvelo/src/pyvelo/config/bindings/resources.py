"""Reads of what makes a resource: a profile's name, an edge's identity, a group."""

from collections.abc import Callable
from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import Final, TypedDict

from pyvelo.config.bindings.base import Binding, Names, Read, Unrepresentable
from pyvelo.config.bindings.helpers import cidr, expect, typed
from pyvelo.config.snapshot import EdgeWire, ProfileWire
from pyvelo.core.json import Json, is_dict, is_list
from pyvelo.wire.families import FAMILIES, family_of


class _Licence(TypedDict):
    id: int
    name: str


class _EdgeRecord(TypedDict):
    name: str
    modelNumber: str
    licenses: list[_Licence]


class _Prefix(TypedDict):
    ip: str
    mask: str
    rule_type: str


def profile_name(wire: ProfileWire) -> str:
    """The profile's name."""
    return str(wire.record["name"])


@dataclass(frozen=True)
class _Identity:
    profile: str
    model: str
    licence: str | None


def edge_family(wire: EdgeWire) -> Read[str]:
    """The edge's device family, or why its model number names none."""
    model = str(wire.record.get("modelNumber"))
    family = family_of(model)
    if family not in FAMILIES:
        return Unrepresentable(f"modelNumber {model!r} is no known family")
    return family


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
        profile_name(wire.profile), family, licences[0] if licences else None
    )


def _identity_part(
    part: Callable[[_Identity], str | None],
) -> Callable[[EdgeWire, Names], Read[str | None]]:
    def get(wire: EdgeWire, names: Names) -> Read[str | None]:
        del names
        identity = _identity(wire)
        return identity if isinstance(identity, Unrepresentable) else part(identity)

    return get


EDGE_PROFILE: Final = Binding[EdgeWire, str | None](
    "profile", _identity_part(lambda identity: identity.profile)
)
EDGE_MODEL: Final = Binding[EdgeWire, str | None](
    "model", _identity_part(lambda identity: identity.model)
)
EDGE_LICENCE: Final = Binding[EdgeWire, str | None](
    "licence", _identity_part(lambda identity: identity.licence)
)


def address_group_prefixes(row: dict[str, Json]) -> Read[tuple[IPv4Network, ...]]:
    """An address group's prefixes, from its rows of address and dotted mask."""
    label = f"address group {row['name']!r}"
    data = row.get("data")
    if not is_list(data):
        return Unrepresentable(f"{label}: data is {data!r}, not a list of prefixes")
    prefixes: list[IPv4Network] = []
    for value in data:
        item = value if is_dict(value) else {}
        at = f"{label} entry {item.get('ip')}/{item.get('mask')}"
        if problem := expect(at, item, {"rule_type": "prefix"}):
            return problem
        prefix = typed(at, item, _Prefix)
        if isinstance(prefix, Unrepresentable):
            return prefix
        try:
            address = cidr(prefix["ip"], prefix["mask"])
        except ValueError:
            return Unrepresentable(f"{at}: not an IPv4 address and mask")
        if address.ip != address.network.network_address:
            return Unrepresentable(f"{at}: the address has host bits set")
        prefixes.append(address.network)
    return tuple(sorted(prefixes))
