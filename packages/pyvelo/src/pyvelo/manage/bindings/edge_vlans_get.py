"""Reads of an edge's own addresses on its profile's per-edge VLANs."""

from collections.abc import Mapping
from typing import NamedTuple, NotRequired, TypedDict

from pyvelo.core.json import Json, is_dict
from pyvelo.manage.bindings.base import Names, Read, Unrepresentable
from pyvelo.manage.bindings.helpers import as_object, overrides, segment_ids, typed
from pyvelo.manage.bindings.vlan_override_rows import (
    OWN_KEYS,
    fixed_ips,
    fixed_within,
    read_own,
)
from pyvelo.manage.bindings.vlans_get import (
    VLANS,
    listed_twice,
    networks,
    read_vlan,
    row_label,
    vlan_id_of,
)
from pyvelo.manage.model.edge_vlans import EdgeVlan, FixedIp
from pyvelo.manage.model.vlan import (
    DhcpServer,
    PerEdge,
    Vlan,
    numbered_vlan,
    vlan_label,
)
from pyvelo.manage.snapshot import EdgeWire


class _EdgeNetwork(TypedDict):
    vlanId: int
    override: NotRequired[bool]
    cidrIp: str | None
    cidrPrefix: int | None


def _with(row: dict[str, Json], made: dict[str, Json], *keys: str) -> dict[str, Json]:
    kept = {key: value for key, value in row.items() if key not in keys}
    return kept | {key: made[key] for key in keys if key in made}


def _differs(
    label: str,
    raw: dict[str, Json],
    made: dict[str, Json],
    segments: Mapping[int, str],
    expected: tuple[int, Vlan],
) -> Unrepresentable | None:
    own: tuple[str, ...] = ()
    if isinstance(expected[1].addressing, PerEdge):
        own = OWN_KEYS if raw.get("cidrIp") is not None else ("cidrIp", "cidrPrefix")
    # A profile write leaves the edge's bindEdgeAddress; the VCO goes by the profile's.
    row = _with(raw, made, *own, "bindEdgeAddress", "interfaces", "override", "fixedIp")
    for key in ("dhcp", "ospf"):
        inner, made_inner = raw.get(key), made.get(key)
        # Without the profile's block, only override false inherits from the profile.
        if is_dict(inner) and (is_dict(made_inner) or inner.get("override") is False):
            row[key] = _with(inner, as_object(made_inner), "override")
    if read_vlan(row, segments) == expected:
        return None
    return Unrepresentable(f"{label}: the row differs from the profile's")


def unaddressed_prefix(stored: Json, made: Mapping[str, Json], length: int) -> bool:
    """Whether an edge row with no address may store *stored* as its cidrPrefix.

    A profile write adds the profile row's prefix; the UI's first profile save
    nulls the profile row's prefix while the edges keep the VLAN's length.
    """
    return stored in (made.get("cidrPrefix"), length)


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
            label,
            fixed_within(fixed, addressing.address.network),
            "fixed IPs on a shared VLAN are not supported yet",
        )
    length = addressing.prefix_length
    if row["cidrIp"] is None and unaddressed_prefix(row["cidrPrefix"], made, length):
        return _without_fixed(label, fixed, "fixed IPs need the edge's address")
    if row["cidrIp"] is None:
        return Unrepresentable(
            f"{label}: cidrPrefix is {row['cidrPrefix']} but there is no cidrIp"
        )
    return read_own(label, raw, fixed)


class ProfileVlan(NamedTuple):
    """A profile VLAN as an edge's rows refer to it, and its stored row."""

    vlan: Vlan
    made: dict[str, Json]


class ProfileVlans(NamedTuple):
    """The edge's profile's VLANs by VLAN ID, and its segment names by ID."""

    by_id: Mapping[int, ProfileVlan]
    segments: Mapping[int, str]


def profile_vlans(wire: EdgeWire, names: Names) -> Read[ProfileVlans] | None:
    """The VLANs of the edge's profile; None for an edge with no profile."""
    if wire.profile is None:
        return None
    vlans = VLANS.get(wire.profile, names)
    if isinstance(vlans, Unrepresentable):
        return Unrepresentable(f"the profile's VLANs cannot be read: {vlans.reason}")
    made = {vlan_id_of(row): row for row in networks(wire.profile)}
    by_id = {
        vlan_id: ProfileVlan(vlan, made[vlan_id]) for vlan_id, vlan in vlans.items()
    }
    return ProfileVlans(by_id, segment_ids(wire.profile))


def _edge_vlan(
    raw: dict[str, Json], found: ProfileVlans
) -> Read[tuple[int, EdgeVlan | None]]:
    label = row_label(raw)
    row = typed(label, raw, _EdgeNetwork)
    if isinstance(row, Unrepresentable):
        return row
    vlan_id = row["vlanId"]
    if vlan_id not in found.by_id:
        return Unrepresentable(f"{label}: the profile has no such VLAN")
    vlan, made = found.by_id[vlan_id]
    label = vlan_label(vlan_id, vlan.name)
    if problem := overrides(label, row.get("override", False)) or _differs(
        label, raw, made, found.segments, (vlan_id, vlan)
    ):
        return problem
    own = _own(label, raw, row, vlan, made)
    return own if isinstance(own, Unrepresentable) else (vlan_id, own)


def edge_vlans(
    wire: EdgeWire, profile: Read[ProfileVlans] | None
) -> Read[dict[int, EdgeVlan]]:
    """The edge's own values on its profile's VLANs; one bad row holds them all.

    Rows with `override` true are the edge's overrides and local VLANs.
    """
    rows = networks(wire)
    if profile is None:
        return Unrepresentable("the edge has VLAN rows but no profile") if rows else {}
    if isinstance(profile, Unrepresentable):
        return profile
    seen: set[int] = set()
    addressed: dict[int, EdgeVlan] = {}
    for raw in rows:
        if raw.get("override") is True:
            if (taken := vlan_id_of(raw)) is not None:
                seen.add(taken)
            continue
        read = _edge_vlan(raw, profile)
        if isinstance(read, Unrepresentable):
            return read
        vlan_id, own = read
        if vlan_id in seen:
            name = profile.by_id[vlan_id].vlan.name
            return listed_twice(vlan_label(vlan_id, name))
        seen.add(vlan_id)
        if own is not None:
            addressed[vlan_id] = own
    if missing := sorted(profile.by_id.keys() - seen):
        names = [numbered_vlan(n, profile.by_id[n].vlan.name) for n in missing]
        return Unrepresentable(_not_carried(names))
    return addressed


def _not_carried(missing: list[str]) -> str:
    if len(missing) == 1:
        return f"the edge does not carry VLAN {missing[0]}: it has no row for it"
    return (
        f"the edge does not carry VLANs {', '.join(missing)}: it has no rows for them"
    )
