"""Writes of an edge's own static addresses on its routed ports."""

from collections.abc import Mapping

from pyvelo.config.bindings.base import Unrepresentable
from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.edge_interfaces_get import read_port
from pyvelo.config.bindings.helpers import as_object, rows_at
from pyvelo.config.bindings.interfaces_get import INTERFACES
from pyvelo.config.bindings.override_rows import (
    address_row,
    inherited_row,
    profile_row,
)
from pyvelo.config.bindings.put_helpers import (
    edge_family_of,
    fill_absent,
    stamped,
    with_module,
)
from pyvelo.config.bindings.switched_rows import (
    given_back_routed,
    given_back_switched,
)
from pyvelo.config.model.edge_overrides import EdgeInterface
from pyvelo.config.model.profile import Interface, Routed
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import Absent, Json, is_dict, is_list


def _profile_ports(
    wire: EdgeWire, family: str, ctx: Desired
) -> Mapping[str, Interface]:
    models = INTERFACES.get(wire.profile, ctx.names) if wire.profile else None
    if models is None or isinstance(models, Unrepresentable):
        raise PutError("the profile's ports cannot be read")
    if family not in models:
        raise PutError(f"the profile has no {family} ports")
    return models[family].interfaces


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


def append_routed(module: dict[str, Json], row: dict[str, Json]) -> None:
    """Add *row* to the routed rows of edge device settings *module*."""
    rows = as_object(module.get("data")).get("routedInterfaces")
    if not is_list(rows):
        raise PutError("the edge's device settings hold no routed rows")
    rows.append(row)


def routed_by_name(module: dict[str, Json]) -> dict[str, dict[str, Json]]:
    """The edge's routed rows in deviceSettings module *module*, by port name."""
    rows = rows_at(as_object(module.get("data")), "routedInterfaces")
    return {name: row for row in rows if isinstance(name := row.get("name"), str)}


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
    append_routed(module, rebuilt)


def put_edge_port(
    wire: EdgeWire, port: str, want: EdgeInterface | Absent, ctx: Desired
) -> EdgeWire:
    """*wire* with *port* inherited from the profile and addressed as *want*.

    A port the file takes over (*want* absent) is left to the overrides' put.
    """
    if isinstance(want, Absent):
        return wire
    family = edge_family_of(wire)
    made = _profile_ports(wire, family, ctx).get(port)
    if made is None:
        raise PutError(f"the profile has no port {port}")
    static = isinstance(made, Routed) and made.addressing == "static"
    if not static and want != EdgeInterface():
        raise PutError(f"port {port}: the profile sets no static address")
    profile = profile_row(wire, family, port)

    def change(module: dict[str, Json]) -> None:
        switched = given_back_switched(module, port)
        if profile is None:
            _ = given_back_routed(module, port)
            return
        row = routed_by_name(module).get(port)
        if row is None:
            _put_missing_row(module, port, profile, want, switched=switched)
            return
        if row.get("override") is True:
            given_back = inherited_row(profile, want, stored=row)
            row.clear()
            row.update(given_back)
            return
        if not static or ("override" in row and read_port(port, row, made) == want):
            return
        _addressed(row, port, want)

    return with_module(wire, "deviceSettings", change)
