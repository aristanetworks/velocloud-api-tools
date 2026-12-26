"""Reading an edge's high availability from its device settings and its record."""

from typing import Final, TypedDict

from pyvelo.client.enums.edge import HaType
from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Binding, Names, Read, Unrepresentable
from pyvelo.manage.bindings.helpers import (
    as_object,
    device_segments,
    is_enabled,
    module_data,
    typed,
)
from pyvelo.manage.model.high_availability import (
    ActiveStandby,
    HighAvailability,
    NoHighAvailability,
)
from pyvelo.manage.snapshot import EdgeWire


class _Pair(TypedDict):
    interface: str


def stored_high_availability(wire: EdgeWire) -> dict[str, Json]:
    """The high availability block of *wire*'s device settings; empty when absent."""
    return as_object(module_data(wire, "deviceSettings").get("ha"))


def other_high_availability(wire: EdgeWire) -> str | None:
    """What *wire* has that no mode states: a hub cluster or VRRP; None if neither."""
    reported = as_object(wire.record.get("ha")).get("type")
    if reported in {HaType.ACTIVE_ACTIVE, HaType.CLUSTER}:
        return "in a hub cluster"
    # With a pair on as well, the record names only the pair.
    if reported == HaType.VRRP or any(
        is_enabled(as_object(segment.get("vrrp")))
        for segment in device_segments(wire).values()
    ):
        return "running VRRP"
    return None


def _high_availability(wire: EdgeWire, names: Names) -> Read[HighAvailability | None]:
    del names
    block = stored_high_availability(wire)
    if not is_enabled(block):
        if other_high_availability(wire) is not None:
            return None
        return NoHighAvailability(mode="none")
    pair = typed("high availability", block, _Pair)
    if isinstance(pair, Unrepresentable):
        return pair
    return ActiveStandby(
        mode="active_standby",
        interface=pair["interface"],
        unique_lan_mac=block.get("vmacoverride") is True,
    )


HIGH_AVAILABILITY: Final = Binding[EdgeWire, HighAvailability | None](
    "high_availability", _high_availability, "deviceSettings"
)
