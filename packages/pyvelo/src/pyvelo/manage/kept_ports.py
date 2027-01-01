"""What an edge takes over to keep its ports as they are while its profile changes.

Lost VLAN: a VLAN that the profile's write removes. The VCO removes it from the edge
    too. It refuses the write while a port of the edge's own carries the VLAN, unless
    the edge takes it over.
"""

from collections.abc import Collection, Mapping
from typing import Final

from pydantic import ValidationError

from pyvelo.manage.compare import FieldChange, differences
from pyvelo.manage.flatten import FieldPath, Leaves, flatten, under, within
from pyvelo.manage.model.edge_overrides import (
    OWN_PORTS,
    PORT_OVERRIDES,
    VLAN_OVERRIDES,
    EdgeOverrides,
    PortOverride,
    SwitchedOverride,
)
from pyvelo.manage.model.profile import Disabled, vlans_carried
from pyvelo.manage.model.vlan import VLANS_FIELD, VlanSettings, vlans_lost
from pyvelo.manage.overlay import field_value
from pyvelo.manage.port_vlans import inherited_ports

_OVERRIDES: Final = PORT_OVERRIDES[:1]
_SETTINGS: Final = frozenset(VlanSettings.model_fields)


def _vlan_as_it_is(edge: Leaves, profile: Leaves, at: FieldPath) -> Leaves | None:
    """The leaves that take the VLAN at *at* over as the edge has it now.

    None when the edge has no address of its own there, or a setting is not known.
    """
    own = under(edge, (at,))
    theirs = {p: v for p, v in under(profile, (at,)).items() if p[len(at)] in _SETTINGS}
    if (*at, "address") not in own or frozenset(
        p[len(at)] for p in theirs
    ) != _SETTINGS:
        return None
    taken = {**theirs, **own}
    try:
        _ = field_value(EdgeOverrides, "vlans", taken)
    except ValidationError:
        return None
    return taken


def kept_through(  # noqa: PLR0913 (the three settings, the family and the ports)
    edge: Leaves,
    profile_before: Leaves,
    profile_after: Leaves,
    model: str,
    *,
    ports: Collection[str],
    own_rows: Mapping[str, frozenset[int]],
    outlive_profile: Collection[int],
) -> tuple[FieldChange, ...] | None:
    """The take-overs that keep each of *ports* as it is through its profile's write.

    *own_rows* holds the VLANs in the row of each port that the edge has as its own, and
    *outlive_profile* those that can be read on the edge once the profile lacks them.
    None when a port or a VLAN cannot be taken over exactly as the edge has it.
    """
    lost = vlans_lost(profile_before, profile_after)
    stated = inherited_ports(profile_before, model)
    interfaces: dict[str, PortOverride] = {}
    carried = set[int]()
    for port in ports:
        if port in own_rows:
            carried |= own_rows[port]
            continue
        inherited = stated.get(port)
        # A port disabled in the profile does not show the VLANs its row still has.
        if isinstance(inherited, Disabled) and lost:
            return None
        if not isinstance(inherited, SwitchedOverride):
            return None
        interfaces[port] = inherited
        carried.update(vlans_carried(inherited))
    units: list[FieldPath] = [(*OWN_PORTS, port) for port in interfaces]
    taken = under(flatten(EdgeOverrides(interfaces=interfaces)).leaves, units)
    for vlan_id in sorted(carried & lost):
        entry = str(vlan_id)
        if under(edge, ((*VLAN_OVERRIDES, entry),)):
            continue
        if vlan_id not in outlive_profile:
            return None
        at = (*VLANS_FIELD, entry)
        if (vlan := _vlan_as_it_is(edge, profile_before, at)) is None:
            return None
        units.append(at)
        taken |= vlan
    now = {path: value for path, value in edge.items() if not within(path, units)}
    now |= {(*_OVERRIDES, *path): value for path, value in taken.items()}
    return tuple(differences(now, edge))
