"""Reads of what makes a resource: an edge's identity and profile, a group."""

from collections.abc import Callable
from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import Final, TypedDict

from pyvelo.config.bindings.base import Binding, Names, Read, Unrepresentable
from pyvelo.config.bindings.helpers import cidr, expect, typed
from pyvelo.config.snapshot import EdgeWire, vco_name
from pyvelo.core.json import Json, is_dict, is_list
from pyvelo.wire.families import FAMILIES, family_of, ignored


class _Licence(TypedDict):
    name: Json


class _EdgeRecord(TypedDict):
    name: Json
    modelNumber: str
    licenses: list[_Licence]


class _Prefix(TypedDict):
    ip: str
    mask: str | int
    rule_type: str


@dataclass(frozen=True)
class _Identity:
    profile: str
    model: str
    licence: Json


def edge_family(wire: EdgeWire) -> Read[str]:
    """The edge's device family, or why its model number names none."""
    model = str(wire.record.get("modelNumber"))
    family = family_of(model)
    if family not in FAMILIES:
        return Unrepresentable(f"modelNumber {model!r} is no known family")
    return family


def ignored_family(wire: EdgeWire) -> Unrepresentable | None:
    """Why the edge cannot be read: pyvelo ignores its device family."""
    family = edge_family(wire)
    if isinstance(family, Unrepresentable) or (reason := ignored(family)) is None:
        return None
    return Unrepresentable(f"{family} is not supported: {reason}")


def ignored_family_edges(names: Names) -> Unrepresentable | None:
    """Why no profile can be read: the enterprise has edges of an ignored family."""
    by_family: dict[str, list[str]] = {}
    for edge, family in sorted(names.edge_families.items()):
        if ignored(family) is not None:
            by_family.setdefault(family, []).append(edge)
    if not by_family:
        return None
    family, edges = min(by_family.items())
    return Unrepresentable(
        f"the enterprise has {len(edges)} {family} edge{'s' if len(edges) > 1 else ''}"
        f" ({', '.join(map(repr, edges))}); pyvelo does not manage profiles where"
        f" {family} edges exist, because it ignores a profile's {family} block:"
        f" {ignored(family)}"
    )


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


def _address_group_prefixes(
    row: dict[str, Json], names: Names
) -> Read[tuple[IPv4Network, ...]]:
    del names
    return address_group_prefixes(row)


ADDRESS_GROUP_PREFIXES: Final = Binding[dict[str, Json], tuple[IPv4Network, ...]](
    "prefixes", _address_group_prefixes, "object"
)
