"""Write an edge port as inherited, routed or switched."""

from collections.abc import Mapping

from pyvelo.core.json import Json, is_dict, is_list
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.desired import PutError
from pyvelo.manage.bindings.edge_interfaces_get import read_port
from pyvelo.manage.bindings.edge_lan import EdgeLan
from pyvelo.manage.bindings.helpers import as_object, named_row, rows_at
from pyvelo.manage.bindings.interface_rows import WAN_SEGMENT_ID
from pyvelo.manage.bindings.interfaces_put import ROUTED
from pyvelo.manage.bindings.override_rows import (
    address_row,
    inherited_row,
    is_sfp,
    override_row,
    profile_row,
)
from pyvelo.manage.bindings.put_helpers import (
    edge_family_of,
    fill_absent,
    replace_row,
    segment_id,
    stamped,
)
from pyvelo.manage.bindings.switched_rows import (
    given_back_routed,
    given_back_switched,
    override_refusal,
    put_switched_override,
)
from pyvelo.manage.model.edge_overrides import EdgeInterface, PortOverride
from pyvelo.manage.model.profile import Routed
from pyvelo.manage.snapshot import EdgeWire


def _addressed(row: dict[str, Json], port: str, interface: EdgeInterface) -> None:
    if interface.address is None:
        if "override" in row and as_object(row.get("addressing")).get("cidrIp"):
            raise PutError(f"port {port}: removing its address is not supported yet")
        return
    if not is_dict(addressing := row.get("addressing")):
        raise PutError(f"port {port} has no addressing")
    address_row(addressing, interface)
    if "override" not in row:
        row["override"] = False
        fill_absent(row, stamped("edge_routed_first_address"))


def _append_routed(module: dict[str, Json], row: dict[str, Json]) -> None:
    """Add *row* to the routed rows of edge device settings *module*."""
    rows = as_object(module.get("data")).get("routedInterfaces")
    if not is_list(rows):
        raise PutError("the edge's device settings hold no routed rows")
    rows.append(row)


def _routed_row(module: dict[str, Json], port: str) -> dict[str, Json] | None:
    """The edge's routed row of *port* in deviceSettings module *module*, if any."""
    return named_row(rows_at(as_object(module.get("data")), *ROUTED), port)


def _put_missing_row(
    module: dict[str, Json],
    port: str,
    profile: Mapping[str, Json],
    want: EdgeInterface,
    *,
    switched: bool,
) -> None:
    if not switched:
        if want == EdgeInterface():
            return
        raise PutError(f"the edge has no routed row for port {port}")
    rebuilt = inherited_row(profile, want, stored=profile)
    if want.address is not None:
        fill_absent(rebuilt, stamped("edge_routed_first_address"))
    _append_routed(module, rebuilt)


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
    static = isinstance(made, Routed) and made.addressing == "static"
    if not static and want != EdgeInterface():
        raise PutError(f"port {port}: the profile sets no static address")
    profile = profile_row(wire, family, port)

    switched = given_back_switched(module, port)
    if profile is None:
        _ = given_back_routed(module, port)
        return
    row = _routed_row(module, port)
    if row is None:
        _put_missing_row(module, port, profile, want, switched=switched)
        return
    if row.get("override") is True:
        replace_row(row, inherited_row(profile, want, stored=row))
        return
    if not static or ("override" in row and read_port(port, row, made) == want):
        return
    _addressed(row, port, want)


def put_override_port(
    wire: EdgeWire,
    module: dict[str, Json],
    port: str,
    want: PortOverride,
    ids: Mapping[str, int],
) -> None:
    """Set one port override, replacing any row of the opposite kind."""
    family = edge_family_of(wire)
    if reason := override_refusal(wire, family, port, want):
        raise PutError(f"port {port}: {reason}")
    if not isinstance(want, Routed):
        put_switched_override(wire, module, port, want, ids)
        return
    made = profile_row(wire, family, port)
    if made is None:
        raise PutError(f"the profile has no routed row for port {port}")
    segment = WAN_SEGMENT_ID if want.segment is None else segment_id(wire, want.segment)

    _ = given_back_switched(module, port)
    stored = _routed_row(module, port)
    row = override_row(
        made, want, segment, sfp=is_sfp(family, port), stored=stored or {}
    )
    if stored is not None:
        replace_row(stored, row)
        return
    _append_routed(module, row)
