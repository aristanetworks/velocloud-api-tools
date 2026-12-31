"""Reads of an edge's own addresses on its profile's per-edge VLANs."""

from collections.abc import Iterable, Mapping
from ipaddress import IPv4Network
from typing import NamedTuple, NotRequired, TypedDict

from pyvelo.core.json import Json, is_dict
from pyvelo.manage.bindings.base import Names, Read, Unrepresentable
from pyvelo.manage.bindings.helpers import as_object, overrides, segment_ids, typed
from pyvelo.manage.bindings.vlan_override_rows import OWN_KEYS, fixed_ips, read_own
from pyvelo.manage.bindings.vlans_get import VLANS, networks, read_vlan, vlan_id_of
from pyvelo.manage.model.edge_vlans import EdgeVlan, FixedIp
from pyvelo.manage.model.vlan import DhcpServer, PerEdge, Vlan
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
    vlan: tuple[str, Vlan],
) -> Unrepresentable | None:
    own: tuple[str, ...] = ()
    if isinstance(vlan[1].addressing, PerEdge):
        own = OWN_KEYS if raw.get("cidrIp") is not None else ("cidrIp", "cidrPrefix")
    # A profile write leaves the edge's bindEdgeAddress; the VCO goes by the profile's.
    row = _with(raw, made, *own, "bindEdgeAddress", "interfaces", "override", "fixedIp")
    for key in ("dhcp", "ospf"):
        inner, made_inner = raw.get(key), made.get(key)
        # Without the profile's block, only override false inherits from the profile.
        if is_dict(inner) and (is_dict(made_inner) or inner.get("override") is False):
            row[key] = _with(inner, as_object(made_inner), "override")
    if read_vlan(row, segments) == vlan:
        return None
    return Unrepresentable(f"{label}: the row differs from the profile's")


def unaddressed_prefix(stored: Json, made: Mapping[str, Json], length: int) -> bool:
    """Whether an edge row with no address may store *stored* as its cidrPrefix.

    A profile write adds the profile row's prefix; the UI's first profile save
    nulls the profile row's prefix while the edges keep the VLAN's length.
    """
    return stored in (made.get("cidrPrefix"), length)


def fixed_within(fixed: Iterable[FixedIp], network: IPv4Network) -> tuple[FixedIp, ...]:
    """The *fixed* IPs in *network*.

    An edge of a VLAN made shared keeps the others, and the VCO then refuses every
    write of its device settings.
    """
    return tuple(each for each in fixed if each.address in network)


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
    """A profile VLAN as an edge's rows refer to it: name, VLAN and stored row."""

    name: str
    vlan: Vlan
    made: dict[str, Json]


class ProfileVlans(NamedTuple):
    """The edge's profile's VLANs by VLAN ID, and its segment names by ID."""

    by_id: Mapping[int, ProfileVlan]
    segments: Mapping[int, str]

    def of(self, row: Mapping[str, Json]) -> ProfileVlan | None:
        """The profile VLAN edge row *row* is for, matched by VLAN ID, if any."""
        vlan_id = vlan_id_of(row)
        return None if vlan_id is None else self.by_id.get(vlan_id)


def profile_vlans(wire: EdgeWire, names: Names) -> Read[ProfileVlans] | None:
    """The VLANs of the edge's profile; None for an edge with no profile."""
    if wire.profile is None:
        return None
    vlans = VLANS.get(wire.profile, names)
    if isinstance(vlans, Unrepresentable):
        return Unrepresentable(f"the profile's VLANs cannot be read: {vlans.reason}")
    made = {row.get("vlanId"): row for row in networks(wire.profile)}
    by_id = {
        vlan.vlan_id: ProfileVlan(name, vlan, made[vlan.vlan_id])
        for name, vlan in vlans.items()
    }
    return ProfileVlans(by_id, segment_ids(wire.profile))


def _edge_vlan(
    raw: dict[str, Json], found: ProfileVlans
) -> Read[tuple[str, EdgeVlan | None]]:
    label = f"VLAN {raw.get('vlanId')}"
    row = typed(label, raw, _EdgeNetwork)
    if isinstance(row, Unrepresentable):
        return row
    if row["vlanId"] not in found.by_id:
        return Unrepresentable(f"{label}: the profile has no such VLAN")
    name, vlan, made = found.by_id[row["vlanId"]]
    label = f"{label} {name!r}"
    if problem := overrides(label, row.get("override", False)) or _differs(
        label, raw, made, found.segments, (name, vlan)
    ):
        return problem
    own = _own(label, raw, row, vlan, made)
    return own if isinstance(own, Unrepresentable) else (name, own)


def edge_vlans(
    wire: EdgeWire, profile: Read[ProfileVlans] | None
) -> Read[dict[str, EdgeVlan]]:
    """The edge's own values on its profile's VLANs; one bad row holds them all.

    Rows with `override` true are the edge's overrides and local VLANs.
    """
    rows = networks(wire)
    if profile is None:
        return Unrepresentable("the edge has VLAN rows but no profile") if rows else {}
    if isinstance(profile, Unrepresentable):
        return profile
    seen: set[str] = set()
    addressed: dict[str, EdgeVlan] = {}
    for raw in rows:
        if raw.get("override") is True:
            if (taken := profile.of(raw)) is not None:
                seen.add(taken.name)
            continue
        read = _edge_vlan(raw, profile)
        if isinstance(read, Unrepresentable):
            return read
        name, own = read
        if name in seen:
            return Unrepresentable(f"VLAN {raw['vlanId']} {name!r}: listed twice")
        seen.add(name)
        if own is not None:
            addressed[name] = own
    if missing := sorted({v.name for v in profile.by_id.values()} - seen):
        return Unrepresentable(_not_carried(missing))
    return addressed


def _not_carried(missing: list[str]) -> str:
    if len(missing) == 1:
        return f"the edge does not carry VLAN {missing[0]}: it has no row for it"
    return (
        f"the edge does not carry VLANs {', '.join(missing)}: it has no rows for them"
    )
