from collections.abc import Iterable, Mapping

from pyvelo.config.bindings.helpers import edge_profile_data, module_data
from pyvelo.config.bindings.put_helpers import with_module
from pyvelo.config.identity import Wire
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import Json
from pyvelo.wire.fills import (
    Fill,
    FilledModule,
    WirePath,
    _all_gaps,  # pyright: ignore[reportPrivateUsage] (the oracle walks the fill's gaps)
    completed_edge,
    fill_for,
)


def fill() -> Fill:
    found = fill_for("7.0.1.2")
    assert found is not None
    return found


def missing(
    module: FilledModule, data: Mapping[str, Json], fill: Fill
) -> tuple[WirePath, ...]:
    return tuple(
        gap.path for gap in _all_gaps(fill.modules.get(module, {}), dict(data))
    )


def row_named[R: Mapping[str, object]](rows: Iterable[R], name: str) -> R:
    return next(row for row in rows if row["name"] == name)


def rows_by_name[R: Mapping[str, object]](rows: Iterable[R]) -> dict[str, R]:
    return {str(row["name"]): row for row in rows}


def completed_settings(
    edge: Mapping[str, Json], profile: Mapping[str, Json] | None = None
) -> dict[str, Json]:
    return completed_edge("deviceSettings", edge, profile or {}, fill())


def edge_filled[W: Wire](wire: W) -> W:
    if not isinstance(wire, EdgeWire) or "deviceSettings" not in wire.modules:
        return wire
    data = completed_settings(
        module_data(wire, "deviceSettings"), edge_profile_data(wire, "deviceSettings")
    )
    return with_module(wire, "deviceSettings", lambda found: found.update(data=data))


def vlan_row(vlan_id: int, **held: Json) -> dict[str, Json]:
    row: dict[str, Json] = {"vlanId": vlan_id, "dhcp": {"enabled": True}}
    return row | held


def routed_row(
    name: str, overlay: str = "AUTO_DISCOVERED", **held: Json
) -> dict[str, Json]:
    row: dict[str, Json] = {
        "name": name,
        "wanOverlay": overlay,
        "l2": {"MTU": 1500},
        "ospf": {"enabled": False},
        "v6Detail": {
            "addressing": {"type": "DHCP_STATELESS"},
            "ospf": {"enabled": False},
            "clientPrefixDelegation": None,
        },
    }
    return row | held


def edge_settings(
    networks: list[Json], routed: list[Json] | None = None
) -> dict[str, Json]:
    return {"lan": {"networks": networks}, "routedInterfaces": routed or []}


def profile_settings(
    networks: list[Json], models: dict[str, Json] | None = None
) -> dict[str, Json]:
    return {"lan": {"networks": networks}, "models": models or {}}
