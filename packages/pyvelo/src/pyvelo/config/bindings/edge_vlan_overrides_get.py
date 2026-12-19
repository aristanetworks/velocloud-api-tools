"""Reads of the VLANs an edge takes over from its profile, and of its local VLANs."""

from collections.abc import Callable, Mapping
from typing import Final

from pyvelo.config.bindings.base import (
    KeyedBinding,
    Names,
    PerKey,
    Read,
    Unrepresentable,
)
from pyvelo.config.bindings.edge_vlans_get import (
    ProfileVlan,
    ProfileVlans,
    profile_vlans,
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
    is_local,
    override_networks,
    vlan_id_of,
)
from pyvelo.config.model.edge_vlans import LocalVlan, VlanOverride
from pyvelo.config.model.vlan import Shared
from pyvelo.config.snapshot import EdgeWire
from pyvelo.config.supported import SHARED_VLAN_OVERRIDE
from pyvelo.core.json import Json

type _Rows = list[dict[str, Json]]


def _override_rows(wire: EdgeWire, names: Names) -> Read[tuple[_Rows, ProfileVlans]]:
    rows = override_networks(wire)
    found = profile_vlans(wire, names)
    if found is None:
        empty = ProfileVlans({}, {})
        return Unrepresentable("the edge has no profile") if rows else ([], empty)
    return found if isinstance(found, Unrepresentable) else (rows, found)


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


def vlan_overrides(wire: EdgeWire, names: Names) -> PerKey[VlanOverride]:
    """Each profile VLAN the edge takes over, by name; a row it cannot state is held."""
    read = _override_rows(wire, names)
    if isinstance(read, Unrepresentable):
        return read
    rows, found = read
    result: dict[str, Read[VlanOverride]] = {}
    for raw in rows:
        if (taken := found.of(raw)) is None:
            continue
        if taken.name in result:
            result[taken.name] = Unrepresentable(f"VLAN {taken.name!r}: listed twice")
        else:
            result[taken.name] = _override(raw, taken, found.segments)
    return result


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


def local_vlans(wire: EdgeWire, names: Names) -> PerKey[LocalVlan]:
    """The edge's VLANs its profile lacks, by name; a row it cannot state is held."""
    read = _override_rows(wire, names)
    if isinstance(read, Unrepresentable):
        return read
    rows, found = read
    result: dict[str, Read[LocalVlan]] = {}
    for raw in rows:
        vlan_id = vlan_id_of(raw)
        if vlan_id is None:
            return Unrepresentable(
                f"an override VLAN row's vlanId is {raw.get('vlanId')!r}"
            )
        if not is_local(raw, found.by_id):
            continue
        name = raw.get("name")
        if not isinstance(name, str):
            return Unrepresentable(f"local VLAN {vlan_id}: its name is {name!r}")
        if name in result:
            result[name] = Unrepresentable(f"local VLAN {name!r}: listed twice")
        else:
            result[name] = _local(raw, name, vlan_id, found.segments)
    return result


LOCAL_VLANS: Final = KeyedBinding[EdgeWire, LocalVlan](
    "local_vlans", local_vlans, "deviceSettings"
)
