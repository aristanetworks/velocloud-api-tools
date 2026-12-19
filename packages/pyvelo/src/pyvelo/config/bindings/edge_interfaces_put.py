"""Writes of an edge's own static addresses on its routed ports."""

from collections.abc import Mapping

from pyvelo.config.bindings.base import Unrepresentable
from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.edge_interfaces_get import read_port
from pyvelo.config.bindings.helpers import as_object, rows_at
from pyvelo.config.bindings.interfaces_get import INTERFACES
from pyvelo.config.bindings.put_helpers import stamped, with_module
from pyvelo.config.bindings.resources_get import edge_family
from pyvelo.config.model.edge_overrides import EdgeInterface
from pyvelo.config.model.profile import Interface, Routed
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import Json, copy_json, is_dict


def _profile_ports(wire: EdgeWire, ctx: Desired) -> Mapping[str, Interface]:
    family = edge_family(wire)
    if isinstance(family, Unrepresentable):
        raise PutError(family.reason)
    models = INTERFACES.get(wire.profile, ctx.names) if wire.profile else None
    if models is None or isinstance(models, Unrepresentable):
        raise PutError("the profile's ports cannot be read")
    if family not in models:
        raise PutError(f"the profile has no {family} ports")
    return models[family].interfaces


def _filled(row: dict[str, Json], template: Mapping[str, Json]) -> None:
    for key, value in template.items():
        if key not in row:
            row[key] = copy_json(value)
        elif is_dict(inner := row[key]) and is_dict(value):
            _filled(inner, value)


def _addressed(row: dict[str, Json], port: str, interface: EdgeInterface) -> None:
    address = interface.address
    if address is None:
        if "override" in row and as_object(row.get("addressing")).get("cidrIp"):
            raise PutError(f"port {port}: removing its address is not supported yet")
        return
    if not is_dict(addressing := row.get("addressing")):
        raise PutError(f"port {port} has no addressing")
    addressing |= {
        "cidrIp": str(address.ip),
        "cidrPrefix": address.network.prefixlen,
        "netmask": str(address.netmask),
        "gateway": None if interface.gateway is None else str(interface.gateway),
    }
    if "override" not in row:
        row["override"] = False
        _filled(row, stamped("edge_routed_first_address"))


def put_edge_interfaces(
    wire: EdgeWire, value: Mapping[str, EdgeInterface], ctx: Desired
) -> EdgeWire:
    """*wire* with its static routed ports addressed as *value*."""
    profile = _profile_ports(wire, ctx)
    if unknown := sorted(set(value) - set(profile)):
        raise PutError(f"the profile has no port {', '.join(unknown)}")
    static = {
        port
        for port, mode in profile.items()
        if isinstance(mode, Routed) and mode.addressing == "static"
    }
    if owned := sorted(p for p in set(value) - static if value[p] != EdgeInterface()):
        raise PutError(f"port {', '.join(owned)}: the profile sets no static address")

    def change(module: dict[str, Json]) -> None:
        by_name = {
            row.get("name"): row
            for row in rows_at(as_object(module.get("data")), "routedInterfaces")
        }
        for port in sorted(static):
            want = value.get(port, EdgeInterface())
            if (row := by_name.get(port)) is None:
                if want == EdgeInterface():
                    continue
                raise PutError(f"the edge has no routed row for port {port}")
            if "override" in row and read_port(port, row, profile[port]) == want:
                continue
            _addressed(row, port, want)

    return with_module(wire, "deviceSettings", change)
