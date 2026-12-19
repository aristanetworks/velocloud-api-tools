"""Reads of an edge's own addresses on its profile's per-edge VLANs."""

from collections.abc import Mapping
from typing import Final, NotRequired, TypedDict

from pyvelo.config.bindings.base import Binding, Names, Read, Unrepresentable
from pyvelo.config.bindings.helpers import (
    UNSUPPORTED,
    as_object,
    built,
    ipv4_interface,
    listed,
    overrides,
    read_each,
    segment_ids,
    typed,
    unknown_key,
)
from pyvelo.config.bindings.vlan_dhcp_get import DhcpPool
from pyvelo.config.bindings.vlans_get import VLANS, networks, read_vlan
from pyvelo.config.flatten import render_value
from pyvelo.config.model.edge_vlans import EdgeVlan, FixedIp
from pyvelo.config.model.vlan import DhcpServer, PerEdge, Vlan
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import Json, is_dict


class _EdgeNetwork(TypedDict):
    vlanId: int
    override: NotRequired[bool]
    cidrIp: str | None
    cidrPrefix: int | None


class _FixedWire(TypedDict):
    macAddress: str
    lanIp: str
    description: NotRequired[str]


def _fixed_ip(label: str, stored: Json) -> Read[FixedIp]:
    if not is_dict(stored):
        return Unrepresentable(f"{label}: {render_value(stored)} is not a fixed IP")
    row = typed(label, stored, _FixedWire)
    if isinstance(row, Unrepresentable):
        return row
    if problem := unknown_key(label, stored, _FixedWire.__annotations__):
        return problem
    return built(
        label,
        lambda: FixedIp.model_validate(
            {
                "mac": row["macAddress"],
                "address": row["lanIp"],
                "description": row.get("description", ""),
            }
        ),
    )


def fixed_ips(label: str, raw: Mapping[str, Json]) -> Read[tuple[FixedIp, ...]]:
    """The fixed IPs an edge's VLAN row stores; null or absent reads as none."""
    stored = listed(label, "fixedIp", raw.get("fixedIp"))
    if isinstance(stored, Unrepresentable):
        return stored
    return read_each(
        enumerate(stored),
        lambda item: _fixed_ip(f"{label} fixedIp[{item[0]}]", item[1]),
    )


def _protected(label: str, value: Json) -> Unrepresentable | None:
    if value is True:
        return Unrepresentable(
            f"{label}: override is true; the row is protected from profile writes,"
            f" and {UNSUPPORTED}"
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
    per_edge = isinstance(vlan[1].addressing, PerEdge)
    own = ("cidrIp", "cidrPrefix") if per_edge else ()
    row = _with(raw, made, *own, "interfaces", "override", "fixedIp")
    for key in ("dhcp", "ospf"):
        inner, made_inner = raw.get(key), made.get(key)
        # Without the profile's block, only override false inherits from the profile.
        if is_dict(inner) and (is_dict(made_inner) or inner.get("override") is False):
            row[key] = _with(inner, as_object(made_inner), "override")
    if read_vlan(row, segments) == vlan:
        return None
    if per_edge and read_vlan(_with(row, made, *DhcpPool.WIRE_KEYS), segments) == vlan:
        return Unrepresentable(
            f"{label}: the edge's own prefix or DHCP pool differs from the"
            " profile's; profile writes keep it, and the model states only the"
            " profile's prefix length"
        )
    return Unrepresentable(
        f"{label}: the row differs from the profile's;"
        " the next profile write will rewrite it"
    )


def unaddressed_prefix(stored: Json, made: Mapping[str, Json], length: int) -> bool:
    """Whether an edge row with no address may store *stored* as its cidrPrefix.

    A profile write adds the profile row's prefix; the UI's first profile save
    nulls the profile row's prefix while the edges keep the VLAN's length.
    """
    return stored in (made.get("cidrPrefix"), length)


def _vlan_address(
    label: str, row: _EdgeNetwork, length: int, fixed: tuple[FixedIp, ...]
) -> Read[EdgeVlan]:
    if row["cidrIp"] is None:
        return Unrepresentable(
            f"{label}: cidrPrefix is {row['cidrPrefix']} but there is no cidrIp"
        )
    address = ipv4_interface(label, row["cidrIp"], row["cidrPrefix"])
    if isinstance(address, Unrepresentable):
        return address
    if address.network.prefixlen != length:
        return Unrepresentable(
            f"{label}: cidrPrefix is {row['cidrPrefix']}, not the profile's {length}"
        )
    return built(label, lambda: EdgeVlan(address=address, fixed=fixed))


def _without_fixed(
    label: str, fixed: tuple[FixedIp, ...], reason: str
) -> Unrepresentable | None:
    return Unrepresentable(f"{label}: {reason}") if fixed else None


def _own(
    label: str,
    raw: dict[str, Json],
    row: _EdgeNetwork,
    vlan: Vlan,
    made: dict[str, Json],
) -> Read[EdgeVlan | None]:
    # Under relay or off the VCO keeps fixed IPs that no DHCP server hands out.
    fixed = fixed_ips(label, raw) if isinstance(vlan.dhcp, DhcpServer) else ()
    if isinstance(fixed, Unrepresentable):
        return fixed
    if not isinstance(addressing := vlan.addressing, PerEdge):
        return _without_fixed(
            label, fixed, "fixed IPs on a shared VLAN are not supported yet"
        )
    length = addressing.prefix_length
    if row["cidrIp"] is None and unaddressed_prefix(row["cidrPrefix"], made, length):
        return _without_fixed(label, fixed, "fixed IPs need the edge's address")
    return _vlan_address(label, row, length, fixed)


type _ByVlanId = dict[int, tuple[str, Vlan, dict[str, Json]]]


def _edge_vlan(
    raw: dict[str, Json], by_id: _ByVlanId, segments: dict[int, str]
) -> Read[tuple[str, EdgeVlan | None]]:
    label = f"VLAN {raw.get('vlanId')}"
    row = typed(label, raw, _EdgeNetwork)
    if isinstance(row, Unrepresentable):
        return row
    if row["vlanId"] not in by_id:
        return Unrepresentable(f"{label}: the profile has no such VLAN")
    name, vlan, made = by_id[row["vlanId"]]
    label = f"{label} {name!r}"
    if problem := _protected(label, row.get("override", False)) or _differs(
        label, raw, made, segments, (name, vlan)
    ):
        return problem
    own = _own(label, raw, row, vlan, made)
    return own if isinstance(own, Unrepresentable) else (name, own)


def _edge_vlans(wire: EdgeWire, names: Names) -> Read[dict[str, EdgeVlan]]:
    """The edge's per-edge VLAN addresses by VLAN name; one bad row holds them all."""
    rows = networks(wire)
    if wire.profile is None:
        return Unrepresentable("the edge has VLAN rows but no profile") if rows else {}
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


EDGE_VLANS: Final = Binding[EdgeWire, dict[str, EdgeVlan]](
    "vlans", _edge_vlans, "deviceSettings"
)
