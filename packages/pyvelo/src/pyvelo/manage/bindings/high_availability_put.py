"""Writing an edge's high availability into its device settings."""

from pyvelo.core.json import Json
from pyvelo.manage.bindings.desired import Desired
from pyvelo.manage.bindings.helpers import as_object
from pyvelo.manage.bindings.high_availability_get import HIGH_AVAILABILITY
from pyvelo.manage.bindings.put_helpers import with_module
from pyvelo.manage.model.high_availability import ActiveStandby, HighAvailability
from pyvelo.manage.snapshot import EdgeWire


def put_high_availability(
    wire: EdgeWire, value: HighAvailability | None, ctx: Desired
) -> EdgeWire:
    """*wire* with the pair turned on or off; its settings no file states are kept."""
    if value is None or HIGH_AVAILABILITY.get(wire, ctx.names) == value:
        return wire

    def change(module: dict[str, Json]) -> None:
        data = as_object(module.get("data"))
        block = as_object(data.get("ha"))
        block["enabled"] = isinstance(value, ActiveStandby)
        if isinstance(value, ActiveStandby):
            block["interface"] = value.interface
            block["vmacoverride"] = value.unique_lan_mac
        data["ha"] = block

    return with_module(wire, "deviceSettings", change)
