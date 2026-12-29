"""Reads of one profile port row, switched or routed, and the tables they check."""

from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Final, NamedTuple, TypedDict

from pyvelo.core.json import ABSENT, Json, dig, is_list, same_json, whole
from pyvelo.manage.bindings.base import Read, Unrepresentable
from pyvelo.manage.bindings.desired import PutError
from pyvelo.manage.bindings.helpers import (
    NOT_YET,
    as_object,
    built,
    expect,
    typed,
    unread_key,
)
from pyvelo.manage.flatten import render_value
from pyvelo.manage.model.common import PORTS_NOT_LISTED
from pyvelo.manage.model.profile import (
    Access,
    Interface,
    ReversePathForwarding,
    Routed,
    RoutedLan,
    RoutedPort,
    RoutedWan,
    Trunk,
)
from pyvelo.wire.fills import WirePath
from pyvelo.wire.routed_rows import (
    PORT_OVERLAYS,
    WAN_OVERLAYS,
    PortAddressing,
    PortOverlay,
    WanOverlay,
)
from pyvelo.wire.row_tables import BLOCK_OFF, ROUTED_ROW, made_at, meanings

_TYPES_NOT_LISTED: Final = frozenset({"wireless", "usb"})
TYPICAL_L2: Final[dict[str, Json]] = {
    "MTU": 1500,
    "autonegotiation": True,
    "lldp": BLOCK_OFF,
}
TYPICAL_SWITCHED: Final[dict[str, Json]] = {"cwp": False}
TYPICAL_ADDRESSING: Final[dict[str, Json]] = {
    "cidrIp": None,
    "cidrPrefix": None,
    "gateway": None,
    "netmask": None,
}
WAN_SEGMENT_ID: Final = -1
"""The `segmentId` of every WAN port, which is in no segment."""
ADDRESSING: Final[dict[Json, PortAddressing]] = {
    "DHCP": "dhcp",
    "STATIC": "static",
}
WIRE_ADDRESSING: Final[Mapping[PortAddressing, Json]] = {
    kind: wire for wire, kind in ADDRESSING.items()
}


class PortSettings(TypedDict):
    """The settings of a routed port of either side, by the model's field names."""

    advertise: bool
    nat_direct: bool
    edge_to_edge_encryption: bool
    underlay_accounting: bool
    ping_response: bool
    dns_proxy: bool
    lldp: bool
    rpf: ReversePathForwarding
    description: str


class StatedPort(PortSettings):
    """What a routed row states for a port of either side, by field name."""

    addressing: PortAddressing


class _Setting(NamedTuple):
    paths: tuple[WirePath, ...]
    """The keys of a routed row that together store the setting."""
    values: tuple[tuple[tuple[bool | str, ...], bool | str], ...]
    """What those keys store, with the model's value for it."""


def is_not_listed(
    row: Mapping[str, Json], not_listed: Collection[str] = PORTS_NOT_LISTED
) -> bool:
    """Whether *row* is of a port *not_listed* or of a type `interfaces` leave out."""
    return row.get("type") in _TYPES_NOT_LISTED or row.get("name") in not_listed


def _flag(*path: str) -> _Setting:
    return _Setting((path,), (((True,), True), ((False,), False)))


_SETTINGS: Final[Mapping[str, _Setting]] = {
    "advertise": _flag("advertise"),
    "nat_direct": _flag("natDirect"),
    "edge_to_edge_encryption": _flag("edgeToEdgeEncryption"),
    "underlay_accounting": _flag("underlayAccounting"),
    "ping_response": _flag("pingResponse"),
    "dns_proxy": _flag("dnsProxy"),
    "lldp": _flag("l2", "lldp", "enabled"),
    "rpf": _Setting(
        (("trusted",), ("rpf",)),
        (
            ((False, "SPECIFIC"), "specific"),
            ((True, "LOOSE"), "loose"),
            ((True, "DISABLED"), "disabled"),
        ),
    ),
}


class _Switched(TypedDict):
    name: str
    disabled: Json
    portMode: str
    vlanIds: Json
    l2: dict[str, Json]


class _Routed(TypedDict):
    name: str
    disabled: Json
    wanOverlay: str
    segmentId: int
    addressing: dict[str, Json]
    l2: dict[str, Json]
    ospf: dict[str, Json]


@dataclass(frozen=True)
class RowContext:
    """VLAN names by VLAN ID and segment names by segment ID, for reading port rows."""

    vlans: dict[int, tuple[str, ...]]
    segments: dict[int, str]


def _vlan_list(label: str, ids: Json, at: RowContext) -> Read[tuple[str, ...]]:
    if not is_list(ids):
        return Unrepresentable(f"{label}: vlanIds is {ids!r}, not a list")
    names = [() if (n := whole(i)) is None else at.vlans.get(n, ()) for i in ids]
    if unknown := [str(i) for i, name in zip(ids, names, strict=True) if not name]:
        return Unrepresentable(f"{label}: vlanIds {', '.join(unknown)} name no VLAN")
    if clash := next(
        ((i, n) for i, n in zip(ids, names, strict=True) if len(n) > 1), None
    ):
        return Unrepresentable(
            f"{label}: vlanIds {clash[0]} is the ID of VLANs {', '.join(clash[1])}"
        )
    found = [n for name in names for n in name[:1]]
    if len(set(found)) < len(found):
        return Unrepresentable(f"{label}: vlanIds {ids} lists a VLAN twice")
    return tuple(found)


def read_switched(
    label: str, raw: dict[str, Json], at: RowContext
) -> Read[Access | Trunk]:
    """A switched port row as an access or trunk port, or why not."""
    row = typed(label, raw, _Switched)
    if isinstance(row, Unrepresentable):
        return row
    if problem := expect(label, raw, TYPICAL_SWITCHED) or expect(
        f"{label} l2", row["l2"], TYPICAL_L2
    ):
        return problem
    vlans = _vlan_list(label, row["vlanIds"], at)
    if isinstance(vlans, Unrepresentable):
        return vlans
    untagged = raw.get("untaggedVlan")
    match row["portMode"], vlans, untagged:
        case "access", (vlan,), None:
            return built(label, lambda: Access(mode="access", vlan=vlan))
        case "trunk", (_, *_), _:
            native = _untagged(label, untagged, vlans, at)
            return (
                native
                if isinstance(native, Unrepresentable)
                else built(
                    label,
                    lambda: Trunk(
                        mode="trunk", vlans=tuple(sorted(vlans)), untagged=native
                    ),
                )
            )
        case mode, _, _:
            return Unrepresentable(
                f"{label}: portMode {mode} with vlanIds {row['vlanIds']} and"
                f" untaggedVlan {untagged} is no access or trunk port the model states"
            )


def _untagged(
    label: str, value: Json, vlans: tuple[str, ...], at: RowContext
) -> Read[str]:
    if value == "drop":
        return "drop"
    names = () if (number := whole(value)) is None else at.vlans.get(number, ())
    match names:
        case ():
            return Unrepresentable(f"{label}: untaggedVlan {value} names no VLAN")
        case (name,) if name in vlans:
            return name
        case (name,):
            return Unrepresentable(
                f"{label}: untaggedVlan {value} is {name}, not one of the trunk's VLANs"
            )
        case _:
            return Unrepresentable(
                f"{label}: untaggedVlan {value} is the ID of VLANs {', '.join(names)}"
            )


def wire_overlay(port: RoutedPort) -> Json:
    """The `wanOverlay` of a routed row that states *port*."""
    overlay = port.overlay if isinstance(port, RoutedWan) else "auto_detected"
    return WAN_OVERLAYS[PortOverlay(port.mode, overlay)]


def _unknown_value(
    label: str, row: dict[str, Json], path: WirePath, known: Sequence[Json]
) -> Unrepresentable | None:
    """Why the key at *path* of *row* holds none of the *known* values, or None."""
    *parents, key = path
    stored = as_object(dig(row, *parents)).get(key, ABSENT)
    if any(same_json(stored, wire) for wire in known):
        return None
    *others, last = dict.fromkeys(render_value(wire) for wire in known)
    return Unrepresentable(
        f"{' '.join([label, *parents])}: {key} is {render_value(stored)},"
        f" not {', '.join(others)} or {last}"
    )


def read_settings(label: str, meant: Mapping[str, Json]) -> Read[PortSettings]:
    """The settings routed row *meant*, a row's `meanings`, states, or why not."""
    row = dict(meant)
    found: dict[str, Json] = {"description": row.get("description")}
    for name, (paths, values) in _SETTINGS.items():
        known_by_key = zip(*(wires for wires, _ in values), strict=True)
        for path, known in zip(paths, known_by_key, strict=True):
            if problem := _unknown_value(label, row, path, known):
                return problem
        stored = [dig(row, *path) for path in paths]
        found[name] = next(
            (own for wires, own in values if same_json(stored, list(wires))), None
        )
    return typed(label, found, PortSettings)


def wire_settings(port: Routed) -> Iterator[dict[WirePath, Json]]:
    """What the keys of a routed row that store each setting of *port* hold.

    Its description is not among them.
    """
    stated: dict[str, Json] = port.model_dump(mode="json", include=set(_SETTINGS))
    for name, (paths, values) in _SETTINGS.items():
        wires = next(w for w, own in values if same_json(own, stated[name]))
        yield dict(zip(paths, wires, strict=True))


def set_setting(row: dict[str, Json], path: WirePath, value: Json) -> None:
    """Set the setting at *path* of routed row *row*, in place, to *value*."""
    *parents, key = path
    if (holder := made_at(row, parents)) is None:
        at = ".".join(parents)
        raise PutError(f"port {row['name']}: {at} of the profile's row is no object")
    holder[key] = value


def _addressing(label: str, row: Mapping[str, Json]) -> Read[PortAddressing]:
    addressing = as_object(row.get("addressing"))
    kind = ADDRESSING.get(addressing.get("type"))
    if kind is None:
        shown = render_value(addressing.get("type", ABSENT))
        return Unrepresentable(f"{label}: addressing.type {shown} {NOT_YET}")
    return kind


def port_overlay(label: str, row: Mapping[str, Json]) -> Read[PortOverlay]:
    """The role and overlay of routed row *row*, or why they cannot be read."""
    side = PORT_OVERLAYS.get(row.get("wanOverlay"))
    if side is None:
        shown = render_value(row.get("wanOverlay", ABSENT))
        return Unrepresentable(f"{label}: wanOverlay {shown} {NOT_YET}")
    return side


def read_routed_port[P: Routed](  # noqa: PLR0913 (the row, and what it builds)
    label: str,
    meant: Mapping[str, Json],
    side: PortOverlay,
    segments: Mapping[int, str],
    *,
    wan: Callable[[WanOverlay, StatedPort], P],
    lan: Callable[[str, StatedPort], P],
) -> Read[P]:
    """Routed row *meant*, a row's `meanings`, as *wan* or *lan* builds it, or why not.

    *side* is its `port_overlay`. *wan* gets the port's overlay and *lan* its segment,
    both with the settings either side states.
    """
    addressing = _addressing(label, meant)
    if isinstance(addressing, Unrepresentable):
        return addressing
    segment_id = whole(meant.get("segmentId"))
    segment = None if segment_id is None else segments.get(segment_id)
    if segment_id is None or (side.role == "lan" and segment is None):
        shown = render_value(meant.get("segmentId", ABSENT))
        return Unrepresentable(f"{label}: segmentId {shown} is no segment")
    settings = read_settings(label, meant)
    if isinstance(settings, Unrepresentable):
        return settings
    stated = StatedPort(addressing=addressing, **settings)
    if side.role == "lan" and segment is not None:
        return built(label, lambda: lan(segment, stated))
    return built(label, lambda: wan(side.overlay, stated))


def read_routed(label: str, raw: dict[str, Json], at: RowContext) -> Read[Interface]:
    """A routed port row as a LAN or WAN routed port, or why not."""
    meant = meanings(raw, ROUTED_ROW)
    row = typed(label, meant, _Routed)
    if isinstance(row, Unrepresentable):
        return row
    side = port_overlay(label, meant)
    if isinstance(side, Unrepresentable):
        return side
    if problem := (
        unread_key(label, meant, ROUTED_ROW)
        or (side.role == "wan" and expect(label, meant, {"segmentId": WAN_SEGMENT_ID}))
        or expect(f"{label} addressing", row["addressing"], TYPICAL_ADDRESSING)
    ):
        return problem
    return read_routed_port(
        label,
        meant,
        side,
        at.segments,
        wan=lambda overlay, stated: RoutedWan(mode="wan", overlay=overlay, **stated),
        lan=lambda segment, stated: RoutedLan(mode="lan", segment=segment, **stated),
    )
