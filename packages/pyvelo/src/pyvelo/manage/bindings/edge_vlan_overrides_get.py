"""Reads of the VLANs an edge takes over from its profile, and of its local VLANs."""

from collections.abc import Callable, Mapping
from ipaddress import IPv4Interface
from typing import Final, NamedTuple

from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import (
    PerKeyOf,
    Read,
    Unrepresentable,
    by_key,
)
from pyvelo.manage.bindings.edge_vlans_get import (
    ProfileVlan,
    ProfileVlans,
)
from pyvelo.manage.bindings.helpers import built, segment_id_in, segment_ids
from pyvelo.manage.bindings.vlan_override_rows import (
    WholeVlan,
    local_base,
    read_whole,
    taken_over_row,
    unchanged,
)
from pyvelo.manage.bindings.vlans_get import (
    listed_twice,
    networks,
    override_networks,
    read_vlan,
    row_label,
    same_names,
    vlan_id_of,
)
from pyvelo.manage.model.edge_vlans import LocalVlan, VlanOverride
from pyvelo.manage.model.vlan import Shared, local_vlan_label, vlan_label
from pyvelo.manage.snapshot import EdgeWire, ProfileWire
from pyvelo.manage.supported import SHARED_VLAN_OVERRIDE


def _whole[V: VlanOverride](
    label: str,
    raw: dict[str, Json],
    base: Mapping[str, Json],
    segments: Mapping[int, str],
    make: Callable[[WholeVlan], V],
) -> Read[V]:
    fields = read_whole(label, raw, base, segments)
    if isinstance(fields, Unrepresentable):
        return fields
    value = built(label, lambda: make(fields))
    if isinstance(value, Unrepresentable):
        return value
    segment = segment_id_in(segments, value.segment)
    if segment is None:
        return Unrepresentable(f"{label}: no segment named {value.segment!r}")
    expected = taken_over_row(base, value, segment, stored=raw)
    return unchanged(label, raw, expected) or value


def _override(
    raw: dict[str, Json], vlan_id: int, taken: ProfileVlan, segments: Mapping[int, str]
) -> Read[VlanOverride]:
    label = vlan_label(vlan_id, taken.vlan.name)
    if isinstance(taken.vlan.addressing, Shared):
        return Unrepresentable(f"{label}: {SHARED_VLAN_OVERRIDE}")
    return _whole(label, raw, taken.made, segments, lambda f: VlanOverride(**f))


def take_overs_of_shared(
    wire: EdgeWire, profile: Read[ProfileVlans] | None
) -> dict[int, VlanOverride]:
    """Each take-over of a VLAN that the profile shares now, as it was per edge.

    The VCO leaves such a row as it was, so it lacks the shared address.
    """
    found: dict[int, VlanOverride] = {}
    if profile is None or isinstance(profile, Unrepresentable):
        return found
    for raw in override_networks(wire):
        vlan_id = vlan_id_of(raw)
        if vlan_id is None or (taken := profile.by_id.get(vlan_id)) is None:
            continue
        if not isinstance(taken.vlan.addressing, Shared):
            continue
        label = vlan_label(vlan_id, taken.vlan.name)
        was = taken.made | {"bindEdgeAddress": False, "cidrIp": None}
        value = _whole(label, raw, was, profile.segments, lambda f: VlanOverride(**f))
        if not isinstance(value, Unrepresentable):
            found[vlan_id] = value
    return found


def reads_as_local(
    raw: dict[str, Json], name: str, vlan_id: int, segments: Mapping[int, str]
) -> bool:
    """Whether take-over row *raw* can be read once the profile lacks its VLAN."""
    return not isinstance(_local(raw, name, vlan_id, segments), Unrepresentable)


_ANY_ADDRESS: Final = IPv4Interface("192.0.2.1/24")


def outlive_their_profile(wire: ProfileWire) -> frozenset[int]:
    """The per-edge VLANs of a profile whose take-over can be read once they are gone.

    A take-over copies the profile's row, and a local VLAN has no place for some of
    what that may hold, such as a description.
    """
    segments = segment_ids(wire)
    found: set[int] = set()
    for raw in networks(wire):
        read = read_vlan(raw, segments)
        if isinstance(read, Unrepresentable) or isinstance(read[1].addressing, Shared):
            continue
        vlan_id, vlan = read
        segment = segment_id_in(segments, vlan.segment)
        if segment is None:
            continue
        taken = VlanOverride(
            address=_ANY_ADDRESS,
            segment=vlan.segment,
            dhcp=vlan.dhcp,
            ping_response=vlan.ping_response,
            dns_proxy=vlan.dns_proxy,
            advertise=vlan.advertise,
        )
        row = taken_over_row(raw, taken, segment, stored=raw)
        if reads_as_local(row, vlan.name, vlan_id, segments):
            found.add(vlan_id)
    return frozenset(found)


def _local(
    raw: dict[str, Json], name: str, vlan_id: int, segments: Mapping[int, str]
) -> Read[LocalVlan]:
    label = local_vlan_label(vlan_id, name)
    base = local_base(name, vlan_id, raw)
    return _whole(
        label,
        raw,
        base,
        segments,
        lambda fields: LocalVlan(**fields, name=name),
    )


class VlanOverrides(NamedTuple):
    """Profile and local VLANs by VLAN ID, split by the ID in the original edge row."""

    taken: PerKeyOf[int, VlanOverride]
    local: PerKeyOf[int, LocalVlan]


def vlan_overrides(wire: EdgeWire, profile: Read[ProfileVlans] | None) -> VlanOverrides:
    """Classify each override once. A malformed local row holds only local VLANs."""
    rows = override_networks(wire)
    if profile is None and not rows:
        return VlanOverrides({}, {})
    if profile is None:
        profile = Unrepresentable("the edge has no profile")
    if isinstance(profile, Unrepresentable):
        return VlanOverrides(profile, profile)
    taken: dict[int, Read[VlanOverride]] = {}
    local: dict[int, Read[LocalVlan]] = {}
    names: dict[int, str] = {}
    issue = None
    for raw in rows:
        vlan_id = vlan_id_of(raw)
        if vlan_id is not None and (vlan := profile.by_id.get(vlan_id)) is not None:
            taken[vlan_id] = (
                listed_twice(vlan_label(vlan_id, vlan.vlan.name))
                if vlan_id in taken
                else _override(raw, vlan_id, vlan, profile.segments)
            )
        elif issue is None:
            name = raw.get("name")
            if vlan_id is None:
                issue = Unrepresentable(
                    f"{row_label(raw)}: an override row's vlanId is"
                    f" {raw.get('vlanId')!r}"
                )
            elif not isinstance(name, str):
                issue = Unrepresentable(
                    f"{local_vlan_label(vlan_id)}: its name is {name!r}"
                )
            elif vlan_id in local:
                label = local_vlan_label(vlan_id)
                issue = listed_twice(label, names[vlan_id], name)
            else:
                names[vlan_id] = name
                local[vlan_id] = _local(raw, name, vlan_id, profile.segments)
    issue = issue or same_names(by_key(local).value, what="local VLAN")
    return VlanOverrides(taken, issue or local)
