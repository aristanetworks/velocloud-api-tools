"""Writes of the ports an edge takes over from its profile, each row whole."""

from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.edge_interfaces_put import routed_by_name
from pyvelo.config.bindings.helpers import as_object
from pyvelo.config.bindings.override_rows import (
    is_sfp,
    override_row,
    profile_row,
    take_over_refusal,
)
from pyvelo.config.bindings.put_helpers import edge_family_of, segment_id, with_module
from pyvelo.config.bindings.switched_rows import (
    capability_refusal,
    given_back_switched,
    put_switched_override,
)
from pyvelo.config.model.edge_overrides import EdgeOverrides, PortOverride
from pyvelo.config.model.profile import Routed
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import Absent, Json, is_list


def ports_taken_over(value: EdgeOverrides | None) -> dict[str, PortOverride]:
    """The ports *value* takes over, by port name."""
    return {} if value is None else value.interfaces


def put_override_port(
    wire: EdgeWire, port: str, want: PortOverride | Absent, ctx: Desired
) -> EdgeWire:
    """*wire* with *port*'s row taking over the profile's row as *want* states."""
    del ctx
    if isinstance(want, Absent):
        raise PutError(
            f"port {port}: the edge takes it over, and the file lists it in"
            " neither interfaces nor overrides.interfaces"
        )
    family = edge_family_of(wire)
    if reason := capability_refusal(wire, family, port, want):
        raise PutError(f"port {port}: {reason}")
    if not isinstance(want, Routed):
        return put_switched_override(wire, family, port, want)
    made = profile_row(wire, family, port)
    if made is None:
        raise PutError(f"the profile has no routed row for port {port}")
    if reason := take_over_refusal(made):
        raise PutError(f"port {port}: {reason}")
    segment = -1 if want.segment is None else segment_id(wire, want.segment)

    def change(module: dict[str, Json]) -> None:
        _ = given_back_switched(module, port)
        stored = routed_by_name(module).get(port)
        row = override_row(
            made, want, segment, sfp=is_sfp(family, port), stored=stored or {}
        )
        if stored is not None:
            stored.clear()
            stored.update(row)
            return
        rows = as_object(module.get("data")).get("routedInterfaces")
        if not is_list(rows):
            raise PutError("the edge's device settings hold no routed rows")
        rows.append(row)

    return with_module(wire, "deviceSettings", change)
