"""Writes of a profile's per-family port settings: switched, routed and disabled."""

from collections.abc import Mapping
from typing import Final, Literal

from pyvelo.config.bindings.base import Unrepresentable
from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.helpers import as_object
from pyvelo.config.bindings.interface_rows import (
    ADDRESSING,
    IF_PRESENT_LAN,
    IF_PRESENT_WAN,
    ROLES,
    TYPICAL_LAN,
    TYPICAL_WAN,
)
from pyvelo.config.bindings.interfaces_get import INTERFACES
from pyvelo.config.bindings.put_helpers import (
    rebuilt,
    segment_id,
    stamped,
    with_module,
)
from pyvelo.config.bindings.vlans_get import networks, vlan_id_of
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.config.model.profile import (
    Access,
    Disabled,
    Interface,
    ModelSettings,
    Routed,
    Trunk,
)
from pyvelo.config.snapshot import ProfileWire
from pyvelo.core.json import Json, is_dict, is_list
from pyvelo.wire import TemplateName

SWITCHED: Final = ("lan", "interfaces")
ROUTED: Final = ("routedInterfaces",)
OVERLAYS: Final = {role: overlay for overlay, role in ROLES.items()}
ADDRESSING_TYPES: Final = {mode: kind for kind, mode in ADDRESSING.items()}

type PortKind = Literal["switched", "routed_lan", "routed_wan"]
PORT_TEMPLATES: Final[Mapping[tuple[PortKind, str], TemplateName]] = {
    ("switched", "edge6X0"): "switched_port_edge6X0",
    ("routed_lan", "edge6X0"): "routed_lan_port_edge6X0",
    ("routed_wan", "edge6X0"): "routed_wan_port_edge6X0",
}


def _rows(block: dict[str, Json], family: str, path: tuple[str, ...]) -> list[Json]:
    at: Json = block
    for key in path:
        at = at.get(key) if is_dict(at) else None
    if not is_list(at):
        raise PutError(f"models.{family} has no {'.'.join(path)} list")
    return at


def _find(rows: list[Json], port: str) -> dict[str, Json] | None:
    return next((r for r in rows if is_dict(r) and r.get("name") == port), None)


def port_template(kind: PortKind, family: str) -> dict[str, Json] | None:
    """Port template for *kind* in *family*, or None where none was captured."""
    name = PORT_TEMPLATES.get((kind, family))
    return None if name is None else stamped(name)


def _placed(
    block: dict[str, Json], family: str, port: str, mode: Access | Trunk | Routed
) -> dict[str, Json]:
    switched = isinstance(mode, Access | Trunk)
    into, out = (SWITCHED, ROUTED) if switched else (ROUTED, SWITCHED)
    rows, others = _rows(block, family, into), _rows(block, family, out)
    kind: PortKind = (
        "switched" if switched else "routed_lan" if mode.role == "lan" else "routed_wan"
    )
    if (row := _find(rows, port)) is not None:
        role = ROLES.get(row.get("wanOverlay"))
        if isinstance(mode, Routed) and role not in {None, mode.role}:
            if (template := port_template(kind, family)) is None:
                raise PutError(
                    f"models.{family} {port}: changing a routed port between"
                    " LAN and WAN is not supported yet"
                )
            row = as_object(rebuilt(template, row))
            rows[:] = [row if is_dict(r) and r.get("name") == port else r for r in rows]
        return row
    if _find(others, port) is None:
        raise PutError(f"models.{family} has no row for port {port}")
    if (template := port_template(kind, family)) is None:
        raise PutError(
            f"models.{family} {port}: changing a port between switched and"
            " routed is not supported yet"
        )
    row = template | {"name": port}
    others[:] = [r for r in others if not (is_dict(r) and r.get("name") == port)]
    rows.append(row)
    return row


def _vlan_id(ids: Mapping[str, int], name: str) -> int:
    if name not in ids:
        raise PutError(f"VLAN {name} has no row")
    return ids[name]


def _switched(
    row: dict[str, Json], mode: Access | Trunk, ids: Mapping[str, int]
) -> None:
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


def _routed(wire: ProfileWire, row: dict[str, Json], mode: Routed) -> None:
    wan = mode.role == "wan"
    overlay = OVERLAYS[mode.role]
    row |= {
        "disabled": False,
        "wanOverlay": overlay,
        **(TYPICAL_WAN if wan else TYPICAL_LAN),
    }
    if not wan:
        row["segmentId"] = segment_id(wire, mode.segment or GLOBAL_SEGMENT)
    if_present = IF_PRESENT_WAN if wan else IF_PRESENT_LAN
    row |= {key: value for key, value in if_present.items() if key in row}
    if is_dict(v6 := row.get("v6Detail")):
        v6["wanOverlay"] = overlay
    if is_dict(addressing := row.get("addressing")):
        addressing["type"] = ADDRESSING_TYPES[mode.addressing]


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
            row = _find(rows, port)
            if row is None:
                raise PutError(f"models.{family} has no row for port {port}")
            row["disabled"] = True
        case Access() | Trunk():
            _switched(_placed(block, family, port, mode), mode, ids)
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
