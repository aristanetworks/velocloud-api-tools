"""Reads of the VLANs an edge takes over from its profile, and of its local VLANs."""

from collections.abc import Callable, Mapping
from typing import NamedTuple

from pyvelo.config.bindings.base import (
    PerKey,
    Read,
    Unrepresentable,
)
from pyvelo.config.bindings.edge_vlans_get import (
    ProfileVlan,
    ProfileVlans,
)
from pyvelo.config.bindings.helpers import built, segment_id_in
from pyvelo.config.bindings.vlan_override_rows import (
    WholeVlan,
    local_base,
    read_whole,
    taken_over_row,
    unchanged,
)
from pyvelo.config.bindings.vlans_get import (
    override_networks,
    vlan_id_of,
)
from pyvelo.config.model.edge_vlans import LocalVlan, VlanOverride
from pyvelo.config.model.vlan import Shared
from pyvelo.config.snapshot import EdgeWire
from pyvelo.config.supported import SHARED_VLAN_OVERRIDE
from pyvelo.core.json import Json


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
    raw: dict[str, Json], taken: ProfileVlan, segments: Mapping[int, str]
) -> Read[VlanOverride]:
    label = f"VLAN {taken.vlan.vlan_id} {taken.name!r}"
    if isinstance(taken.vlan.addressing, Shared):
        return Unrepresentable(f"{label}: {SHARED_VLAN_OVERRIDE}")
    return _whole(label, raw, taken.made, segments, lambda f: VlanOverride(**f))


def _local(
    raw: dict[str, Json], name: str, vlan_id: int, segments: Mapping[int, str]
) -> Read[LocalVlan]:
    label = f"local VLAN {vlan_id} {name!r}"
    base = local_base(name, vlan_id, raw)
    return _whole(
        label,
        raw,
        base,
        segments,
        lambda fields: LocalVlan(**fields, vlan_id=vlan_id),
    )


class VlanOverrides(NamedTuple):
    """Profile and local VLANs split by the ID in the original edge row."""

    taken: PerKey[VlanOverride]
    local: PerKey[LocalVlan]


def vlan_overrides(wire: EdgeWire, profile: Read[ProfileVlans] | None) -> VlanOverrides:
    """Classify each override once. A malformed local key holds only local VLANs."""
    rows = override_networks(wire)
    if profile is None and not rows:
        return VlanOverrides({}, {})
    if profile is None:
        profile = Unrepresentable("the edge has no profile")
    if isinstance(profile, Unrepresentable):
        return VlanOverrides(profile, profile)
    taken: dict[str, Read[VlanOverride]] = {}
    local: dict[str, Read[LocalVlan]] = {}
    issue = None
    for raw in rows:
        if (vlan := profile.of(raw)) is not None:
            name = vlan.name
            taken[name] = (
                Unrepresentable(f"VLAN {name!r}: listed twice")
                if name in taken
                else _override(raw, vlan, profile.segments)
            )
        elif issue is None:
            name = raw.get("name")
            if (vlan_id := vlan_id_of(raw)) is None:
                issue = Unrepresentable(
                    f"an override VLAN row's vlanId is {raw.get('vlanId')!r}"
                )
            elif not isinstance(name, str):
                issue = Unrepresentable(f"local VLAN {vlan_id}: its name is {name!r}")
            elif name in local:
                local[name] = Unrepresentable(f"local VLAN {name!r}: listed twice")
            else:
                local[name] = _local(raw, name, vlan_id, profile.segments)
    return VlanOverrides(taken, issue or local)
