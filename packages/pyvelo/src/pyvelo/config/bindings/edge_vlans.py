"""Reads of an edge's own addresses on its profile's per-edge VLANs."""

from dataclasses import dataclass
from typing import Final, TypedDict, override

from pyvelo.config.bindings.base import EdgeBinding, Names, Read, Unrepresentable
from pyvelo.config.bindings.helpers import (
    built,
    ipv4_interface,
    lacks,
    overrides,
    segment_ids,
    typed,
)
from pyvelo.config.bindings.vlans import VLANS, networks, read_vlan
from pyvelo.config.model.edge import EdgeVlan
from pyvelo.config.model.profile import PerEdge, Vlan
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import Json, is_dict


class _EdgeNetwork(TypedDict):
    vlanId: int
    override: bool
    cidrIp: str | None
    cidrPrefix: int | None


def _protected(label: str, value: Json) -> Unrepresentable | None:
    if value is True:
        return Unrepresentable(
            f"{label}: override is true; the row is protected from profile writes,"
            " and edge overrides are not supported yet"
        )
    return overrides(label, value)


def _with(row: dict[str, Json], made: dict[str, Json], *keys: str) -> dict[str, Json]:
    kept = {key: value for key, value in row.items() if key not in keys}
    return kept | {key: made[key] for key in keys if key in made}


def _differs(
    label: str,
    raw: dict[str, Json],
    made: dict[str, Json],
    segments: dict[int, str],
    vlan: tuple[str, Vlan],
) -> Unrepresentable | None:
    own = ("cidrIp", "cidrPrefix") if isinstance(vlan[1].addressing, PerEdge) else ()
    row = _with(raw, made, *own, "interfaces", "override")
    for key in ("dhcp", "ospf"):
        if is_dict(inner := raw.get(key)) and is_dict(made_inner := made.get(key)):
            row[key] = _with(inner, made_inner, "override")
    if read_vlan(row, segments) == vlan:
        return None
    return Unrepresentable(
        f"{label}: the row differs from the profile's;"
        " the next profile write will rewrite it"
    )


def _vlanipv4_interface(label: str, row: _EdgeNetwork, length: int) -> Read[EdgeVlan]:
    address = ipv4_interface(label, row["cidrIp"], row["cidrPrefix"])
    if isinstance(address, Unrepresentable):
        return address
    if address.network.prefixlen != length:
        return Unrepresentable(
            f"{label}: cidrPrefix is {row['cidrPrefix']}, not the profile's {length}"
        )
    return built(label, lambda: EdgeVlan(address=address))


type _ByVlanId = dict[int, tuple[str, Vlan, dict[str, Json]]]


def _edge_vlan(
    raw: dict[str, Json], by_id: _ByVlanId, segments: dict[int, str]
) -> Read[tuple[str, EdgeVlan | None]]:
    label = f"VLAN {raw.get('vlanId')}"
    if problem := lacks(label, raw, _EdgeNetwork.__required_keys__):
        return problem
    row = typed(raw, _EdgeNetwork)
    if row["vlanId"] not in by_id:
        return Unrepresentable(f"{label}: the profile has no such VLAN")
    name, vlan, made = by_id[row["vlanId"]]
    label = f"{label} {name!r}"
    if problem := _protected(label, raw["override"]) or _differs(
        label, raw, made, segments, (name, vlan)
    ):
        return problem
    if not isinstance(vlan.addressing, PerEdge):
        return name, None
    own = _vlanipv4_interface(label, row, vlan.addressing.prefix_length)
    return own if isinstance(own, Unrepresentable) else (name, own)


@dataclass
class EdgeVlans(EdgeBinding[dict[str, EdgeVlan]]):
    """Reads the edge's addresses on per-edge VLANs; one bad row holds them all."""

    field: str = "vlans"

    @override
    def get(self, wire: EdgeWire, names: Names) -> Read[dict[str, EdgeVlan]]:
        """The edge's per-edge VLAN addresses by VLAN name, or why not."""
        rows = networks(wire)
        if wire.profile is None:
            return (
                Unrepresentable("the edge has VLAN rows but no profile") if rows else {}
            )
        profile_vlans = VLANS.get(wire.profile, names)
        if isinstance(profile_vlans, Unrepresentable):
            return Unrepresentable("the profile's VLANs cannot be read")
        made = {row.get("vlanId"): row for row in networks(wire.profile)}
        by_id: _ByVlanId = {
            vlan.vlan_id: (name, vlan, made[vlan.vlan_id])
            for name, vlan in profile_vlans.items()
        }
        segments = segment_ids(wire.profile)
        seen: set[str] = set()
        found: dict[str, EdgeVlan] = {}
        for raw in rows:
            read = _edge_vlan(raw, by_id, segments)
            if isinstance(read, Unrepresentable):
                return read
            name, own = read
            if name in seen:
                return Unrepresentable(f"VLAN {raw['vlanId']} {name!r}: listed twice")
            seen.add(name)
            if own is not None:
                found[name] = own
        if missing := sorted(set(profile_vlans) - seen):
            return Unrepresentable(_not_carried(missing))
        return found


def _not_carried(missing: list[str]) -> str:
    if len(missing) == 1:
        return f"the edge does not carry VLAN {missing[0]}: it has no row for it"
    return (
        f"the edge does not carry VLANs {', '.join(missing)}: it has no rows for them"
    )


EDGE_VLANS: Final = EdgeVlans()
