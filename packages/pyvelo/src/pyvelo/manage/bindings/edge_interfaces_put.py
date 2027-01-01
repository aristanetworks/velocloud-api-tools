"""Write an edge port as inherited, routed or switched."""

from collections.abc import Mapping

from pyvelo.core.json import Json, is_dict, merged
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.desired import PutError
from pyvelo.manage.bindings.edge_interfaces_get import read_port
from pyvelo.manage.bindings.edge_lan import EdgeLan
from pyvelo.manage.bindings.helpers import as_object, named_row, rows_at
from pyvelo.manage.bindings.interfaces_put import ROUTED, port_segment_id
from pyvelo.manage.bindings.override_rows import (
    address_row,
    inherited_row,
    override_row,
    profile_row,
    with_vnf_insertion,
)
from pyvelo.manage.bindings.put_helpers import (
    edge_family_of,
    replace_row,
    stamped,
)
from pyvelo.manage.bindings.switched_rows import (
    given_back_other,
    given_back_routed,
    override_refusal,
    put_switched_override,
    rewritten,
)
from pyvelo.manage.model.common import lan_ports
from pyvelo.manage.model.edge_overrides import EdgeInterface, PortOverride
from pyvelo.manage.model.profile import Routed, takes_edge_address
from pyvelo.manage.snapshot import EdgeWire


def _addressed(row: dict[str, Json], port: str, interface: EdgeInterface) -> None:
    addressing = row.get("addressing")
    had_address = bool(as_object(addressing).get("cidrIp"))
    if interface.address is None:
        if had_address:
            raise PutError(f"port {port}: removing its address is not supported yet")
        return
    if not is_dict(addressing):
        raise PutError(f"port {port} has no addressing")
    address_row(addressing, interface)
    if not had_address:
        row["override"] = False
        replace_row(row, merged(row, stamped("edge_routed_first_address")))


def _routed_row(module: dict[str, Json], port: str) -> dict[str, Json] | None:
    """The edge's routed row of *port* in deviceSettings module *module*, if any."""
    return named_row(rows_at(as_object(module.get("data")), *ROUTED), port)


def _put_missing_row(
    module: dict[str, Json],
    port: str,
    profile: Mapping[str, Json],
    want: EdgeInterface,
    *,
    rebuild: bool,
) -> None:
    if not rebuild:
        if want == EdgeInterface():
            return
        raise PutError(f"the edge has no routed row for port {port}")
    rebuilt = inherited_row(profile, want, stored=profile)
    if want.address is not None:
        rebuilt = merged(rebuilt, stamped("edge_routed_first_address"))
    _ = rewritten(module, ROUTED, port, rebuilt)


def inherit_port(
    original: EdgeLan, module: dict[str, Json], port: str, want: EdgeInterface
) -> None:
    """Restore one profile port and apply its edge address."""
    wire, ports = original.wire, original.profile_ports
    if isinstance(ports, Unrepresentable):
        raise PutError(ports.reason)
    family = edge_family_of(wire)
    made = ports.get(port)
    if made is None:
        raise PutError(f"the profile has no port {port}")
    static = takes_edge_address(made)
    if not static and want != EdgeInterface():
        raise PutError(f"port {port}: the profile sets no static address")
    profile = profile_row(wire, family, port)

    dropped = given_back_other(module, port)
    if profile is None:
        _ = given_back_routed(module, port)
        return
    row = _routed_row(module, port)
    if row is None:
        _put_missing_row(module, port, profile, want, rebuild=dropped)
        return
    if row.get("override") is True:
        replace_row(row, inherited_row(profile, want, stored=row))
        return
    if not static or read_port(port, row, made) == want:
        return
    _addressed(row, port, want)


def put_override_port(
    wire: EdgeWire,
    module: dict[str, Json],
    port: str,
    want: PortOverride,
) -> None:
    """Set one port override, replacing any row of the opposite kind."""
    family = edge_family_of(wire)
    if reason := override_refusal(wire, family, port, want):
        raise PutError(f"port {port}: {reason}")
    if not isinstance(want, Routed):
        put_switched_override(wire, module, port, want)
        return
    made = profile_row(wire, family, port)
    if made is None:
        raise PutError(f"the profile has no routed row for port {port}")
    segment = port_segment_id(wire, want)

    _ = given_back_other(module, port)
    stored = _routed_row(module, port)
    row = override_row(
        made, want, segment, of=lan_ports(family)[port].type, stored=stored or {}
    )
    _ = rewritten(module, ROUTED, port, with_vnf_insertion(row, family))
