"""Writes of a profile's per-family port settings: switched, routed and disabled."""

from collections.abc import Mapping
from typing import Final, Literal

from pyvelo.core.json import Json, dig, is_dict, is_list, same_json
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.desired import Desired, PutError
from pyvelo.manage.bindings.helpers import (
    as_object,
    named_row,
    with_named,
    without_named,
)
from pyvelo.manage.bindings.interface_rows import (
    WAN_SEGMENT_ID,
    WIRE_ADDRESSING,
    set_setting,
    wire_overlay,
    wire_settings,
)
from pyvelo.manage.bindings.interfaces_get import INTERFACES
from pyvelo.manage.bindings.put_helpers import (
    rebuilt,
    segment_id,
    stamped,
    with_module,
)
from pyvelo.manage.bindings.vlans_get import networks, vlan_id_of
from pyvelo.manage.identity import ConfiguredWire
from pyvelo.manage.model.profile import (
    Access,
    Disabled,
    Interface,
    ModelSettings,
    Routed,
    RoutedLan,
    RoutedPort,
    Trunk,
)
from pyvelo.manage.snapshot import ProfileWire
from pyvelo.wire import TemplateName
from pyvelo.wire.routed_rows import (
    OVERLAYS,
    ROLES,
)
from pyvelo.wire.row_tables import ROUTED_ROW, meanings

SWITCHED: Final = ("lan", "interfaces")
ROUTED: Final = ("routedInterfaces",)

type PortKind = Literal["switched", "routed_lan", "routed_wan"]
PORT_TEMPLATES: Final[Mapping[tuple[PortKind, str], TemplateName]] = {
    ("switched", "edge6X0"): "switched_port_edge6X0",
    ("routed_lan", "edge6X0"): "routed_lan_port_edge6X0",
    ("routed_wan", "edge6X0"): "routed_wan_port_edge6X0",
}


def _rows(block: dict[str, Json], family: str, path: tuple[str, ...]) -> list[Json]:
    at = dig(block, *path)
    if not is_list(at):
        raise PutError(f"models.{family} has no {'.'.join(path)} list")
    return at


def port_template(kind: PortKind, family: str) -> dict[str, Json] | None:
    """Port template for *kind* in *family*, or None where none was captured."""
    name = PORT_TEMPLATES.get((kind, family))
    return None if name is None else stamped(name)


def _placed(
    block: dict[str, Json], family: str, port: str, mode: Access | Trunk | RoutedPort
) -> dict[str, Json]:
    switched = isinstance(mode, Access | Trunk)
    into, out = (SWITCHED, ROUTED) if switched else (ROUTED, SWITCHED)
    rows, others = _rows(block, family, into), _rows(block, family, out)
    kind: PortKind = (
        "switched" if switched else "routed_lan" if mode.mode == "lan" else "routed_wan"
    )
    if (row := named_row(rows, port)) is not None:
        role = ROLES.get(row.get("wanOverlay"))
        if isinstance(mode, Routed) and role not in {None, mode.mode}:
            if (template := port_template(kind, family)) is None:
                raise PutError(
                    f"models.{family} {port}: changing a routed port between"
                    " LAN and WAN is not supported yet"
                )
            kept = {k: v for k, v in row.items() if k == "subinterfaces"}
            row = as_object(rebuilt(template, row)) | kept
            rows[:] = with_named(rows, port, row)
        return row
    if named_row(others, port) is None:
        raise PutError(f"models.{family} has no row for port {port}")
    if (template := port_template(kind, family)) is None:
        raise PutError(
            f"models.{family} {port}: changing a port between switched and"
            " routed is not supported yet"
        )
    row = template | {"name": port}
    others[:] = without_named(others, port)
    rows.append(row)
    return row


def _vlan_id(ids: Mapping[str, int], name: str) -> int:
    if name not in ids:
        raise PutError(f"VLAN {name} has no row")
    return ids[name]


def set_switched(
    row: dict[str, Json], mode: Access | Trunk, ids: Mapping[str, int]
) -> None:
    """Make switched port row *row*, in place, carry *mode*'s VLANs by their *ids*."""
    carried = (mode.vlan,) if isinstance(mode, Access) else mode.vlans
    row |= {
        "disabled": False,
        "portMode": mode.mode,
        "vlanIds": list[Json](sorted(_vlan_id(ids, name) for name in carried)),
    }
    if isinstance(mode, Trunk):
        untagged = mode.untagged
        row["untaggedVlan"] = "drop" if untagged == "drop" else _vlan_id(ids, untagged)
    else:
        row.pop("untaggedVlan", None)


def port_segment_id(wire: ConfiguredWire, port: RoutedPort) -> int:
    """The `segmentId` of a routed row that states *port*."""
    if isinstance(port, RoutedLan):
        return segment_id(wire, port.segment)
    return WAN_SEGMENT_ID


def _routed(wire: ProfileWire, row: dict[str, Json], mode: RoutedPort) -> None:
    row |= {
        "disabled": False,
        "wanOverlay": wire_overlay(mode),
        "segmentId": port_segment_id(wire, mode),
    }
    meant = meanings(row, ROUTED_ROW)
    for keys in wire_settings(mode):
        if any(not same_json(dig(meant, *path), value) for path, value in keys.items()):
            for path, value in keys.items():
                set_setting(row, path, value)
    if mode.rpf == "specific" and row.get("trusted") is True:
        row["trusted"] = False
    if meant["description"] != mode.description:
        row["description"] = mode.description
    if is_dict(v6 := row.get("v6Detail")):
        v6["wanOverlay"] = OVERLAYS[mode.mode]
    if is_dict(addressing := row.get("addressing")):
        addressing["type"] = WIRE_ADDRESSING[mode.addressing]


def _port(  # noqa: PLR0913, PLR0917 (where the row is, and what it becomes)
    wire: ProfileWire,
    block: dict[str, Json],
    family: str,
    port: str,
    mode: Interface,
    ids: Mapping[str, int],
) -> None:
    match mode:
        case Disabled():
            rows = _rows(block, family, SWITCHED) + _rows(block, family, ROUTED)
            row = named_row(rows, port)
            if row is None:
                raise PutError(f"models.{family} has no row for port {port}")
            row["disabled"] = True
        case Access() | Trunk():
            set_switched(_placed(block, family, port, mode), mode, ids)
        case Routed():
            _routed(wire, _placed(block, family, port, mode), mode)


def put_models(
    wire: ProfileWire, value: Mapping[str, ModelSettings], ctx: Desired
) -> ProfileWire:
    """*wire* with its families' port settings made *value*; other families pruned."""
    ids = {
        name: vlan_id
        for row in networks(wire)
        if isinstance(name := row.get("name"), str)
        and (vlan_id := vlan_id_of(row)) is not None
    }
    read = INTERFACES.get(wire, ctx.names)
    current = {} if isinstance(read, Unrepresentable) else read

    def change(module: dict[str, Json]) -> None:
        models = as_object(module.get("data")).get("models")
        if not is_dict(models):
            raise PutError("device settings have no models block")
        if added := sorted(set(value) - set(models)):
            raise PutError(
                f"adding device family {', '.join(added)} is not supported yet"
            )
        for family in [f for f in models if f not in value]:
            del models[family]
        for family, settings in value.items():
            block, was = as_object(models[family]), current.get(family)
            for port, mode in settings.interfaces.items():
                if was is None or was.interfaces.get(port) != mode:
                    _port(wire, block, family, port, mode, ids)

    return with_module(wire, "deviceSettings", change)
