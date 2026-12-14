"""Reads of what makes a resource: a profile's name, an edge's identity, a group."""

from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import TypedDict, override

from pyvelo.config.bindings.base import EdgeBinding, Names, Read, Unrepresentable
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


def _identity(wire: EdgeWire) -> Read[dict[str, str | None]]:
    label = f"edge {wire.record.get('name')!r}"
    record = typed(label, wire.record, _EdgeRecord)
    if isinstance(record, Unrepresentable):
        return record
    if wire.profile is None:
        return Unrepresentable(f"{label}: has no profile")
    model = record["modelNumber"]
    family = family_of(model)
    if family not in FAMILIES:
        return Unrepresentable(f"{label}: modelNumber {model!r} is no known family")
    licences = [licence["name"] for licence in record["licenses"]]
    if len(licences) > 1:
        return Unrepresentable(
            f"{label}: licenses {', '.join(map(repr, licences))}; the files state one"
        )
    return {
        "profile": profile_name(wire.profile),
        "model": family,
        "licence": licences[0] if licences else None,
    }


@dataclass
class EdgeIdentity(EdgeBinding[str | None]):
    """Reads one field of an edge's identity; one unreadable field holds all three."""

    field: str

    @override
    def get(self, wire: EdgeWire, names: Names) -> Read[str | None]:
        """The field's value, or why the identity cannot be read."""
        identity = _identity(wire)
        if isinstance(identity, Unrepresentable):
            return identity
        return identity[self.field]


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
