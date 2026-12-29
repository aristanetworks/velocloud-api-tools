"""Reads of one profile port row, switched or routed, and the tables they check."""

from collections.abc import Iterator, Mapping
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
from pyvelo.manage.model.profile import (
    Access,
    Interface,
    ReversePathForwarding,
    Routed,
    Trunk,
)
from pyvelo.wire.routed_rows import (
    PORT_OVERLAYS,
    PortAddressing,
    PortOverlay,
)
from pyvelo.wire.row_tables import ROUTED_ROW, made_at, meanings

UNMODELLED_TYPES: Final = frozenset({"wireless", "usb"})
TYPICAL_L2: Final[dict[str, Json]] = {
    "MTU": 1500,
    "autonegotiation": True,
    "lldp": {"enabled": False},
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
    """The settings of a routed port of either role, by the model's field names."""

    advertise: bool
    nat_direct: bool
    edge_to_edge_encryption: bool
    underlay_accounting: bool
    ping_response: bool
    dns_proxy: bool
    trusted: bool
    lldp: bool
    reverse_path_forwarding: ReversePathForwarding
    description: str


class _Setting(NamedTuple):
    path: tuple[str, ...]
    """Where a routed row stores the setting."""
    values: tuple[tuple[Json, Json], ...] = ((True, True), (False, False))
    """Each value a row stores with the model's value for it; none, any text."""


# trusted comes before rpf, which means something only on a trusted port.
_SETTINGS: Final[Mapping[str, _Setting]] = {
    "advertise": _Setting(("advertise",)),
    "nat_direct": _Setting(("natDirect",)),
    "edge_to_edge_encryption": _Setting(("edgeToEdgeEncryption",)),
    "underlay_accounting": _Setting(("underlayAccounting",)),
    "ping_response": _Setting(("pingResponse",)),
    "dns_proxy": _Setting(("dnsProxy",)),
    "trusted": _Setting(("trusted",)),
    "lldp": _Setting(("l2", "lldp", "enabled")),
    "reverse_path_forwarding": _Setting(
        ("rpf",),
        (("SPECIFIC", "specific"), ("LOOSE", "loose"), ("DISABLED", "disabled")),
    ),
    "description": _Setting(("description",), ()),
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


def role_and_addressing(
    label: str, row: Mapping[str, Json]
) -> Read[tuple[PortOverlay, PortAddressing]]:
    """Routed row *row*'s role, overlay and addressing kind, or why not."""
    addressing = as_object(row.get("addressing"))
    kind = ADDRESSING.get(addressing.get("type"))
    if kind is None:
        shown = render_value(addressing.get("type", ABSENT))
        return Unrepresentable(f"{label}: addressing.type {shown} {NOT_YET}")
    overlay = PORT_OVERLAYS.get(row.get("wanOverlay"))
    if overlay is None:
        shown = render_value(row.get("wanOverlay", ABSENT))
        return Unrepresentable(f"{label}: wanOverlay {shown} {NOT_YET}")
    return overlay, kind


def read_settings(label: str, meant: Mapping[str, Json]) -> Read[PortSettings]:
    """The settings routed row *meant*, a row's `meanings`, states, or why not."""
    row, found = dict(meant), dict[str, Json]()
    for name, (path, values) in _SETTINGS.items():
        *parents, key = path
        stored = as_object(dig(row, *parents)).get(key, ABSENT)
        known = [value for wire, value in values if same_json(stored, wire)]
        if values and not known:
            *others, last = (render_value(wire) for wire, _ in values)
            return Unrepresentable(
                f"{' '.join([label, *parents])}: {key} is {render_value(stored)},"
                f" not {', '.join(others)} or {last}"
            )
        found[name] = known[0] if known else dig(row, *path)
    return typed(label, found, PortSettings)


def wire_settings(port: Routed) -> Iterator[tuple[tuple[str, ...], Json]]:
    """Where a routed row stores each setting of *port*, and the value it stores."""
    stated: dict[str, Json] = port.model_dump(mode="json", include=set(_SETTINGS))
    for name, (path, values) in _SETTINGS.items():
        value = stated[name]
        yield path, next((w for w, own in values if same_json(own, value)), value)


def set_setting(row: dict[str, Json], path: tuple[str, ...], value: Json) -> None:
    """Set the setting at *path* of routed row *row*, in place, to *value*."""
    *parents, key = path
    if (holder := made_at(row, parents)) is None:
        at = ".".join(parents)
        raise PutError(f"port {row['name']}: {at} of the profile's row is no object")
    holder[key] = value


def read_routed(label: str, raw: dict[str, Json], at: RowContext) -> Read[Interface]:
    """A routed port row as a LAN or WAN routed port, or why not."""
    meant = meanings(raw, ROUTED_ROW)
    row = typed(label, meant, _Routed)
    if isinstance(row, Unrepresentable):
        return row
    kind = role_and_addressing(label, meant)
    if isinstance(kind, Unrepresentable):
        return kind
    (role, overlay), addressing = kind
    if problem := (
        unread_key(label, meant, ROUTED_ROW)
        or (role == "wan" and expect(label, meant, {"segmentId": WAN_SEGMENT_ID}))
        or expect(f"{label} addressing", row["addressing"], TYPICAL_ADDRESSING)
    ):
        return problem
    settings = read_settings(label, meant)
    if isinstance(settings, Unrepresentable):
        return settings
    segment = at.segments.get(row["segmentId"]) if role == "lan" else None
    if role == "lan" and segment is None:
        return Unrepresentable(f"{label}: segmentId {row['segmentId']} is no segment")
    return built(
        label,
        lambda: Routed(
            mode="routed",
            role=role,
            addressing=addressing,
            segment=segment,
            overlay=overlay,
            **settings,
        ),
    )
