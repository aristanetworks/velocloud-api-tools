"""Reads of one profile port row, switched or routed, and the tables they check."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, TypedDict

from pyvelo.config.bindings.base import Read, Unrepresentable
from pyvelo.config.bindings.helpers import NOT_YET, as_object, built, expect, typed
from pyvelo.config.flatten import render_value
from pyvelo.config.model.profile import Access, Interface, Routed, Trunk
from pyvelo.core.json import ABSENT, Json, is_list, whole
from pyvelo.wire.routed_rows import (
    IF_PRESENT_ADDRESSING,
    IF_PRESENT_BY_ROLE,
    IF_PRESENT_ROUTED,
    PORT_OVERLAYS,
    PortAddressing,
    PortOverlay,
    PortRole,
)

UNMODELLED_TYPES: Final = frozenset({"wireless", "usb"})
TYPICAL_L2: Final[dict[str, Json]] = {
    "MTU": 1500,
    "autonegotiation": True,
    "lldp": {"enabled": False},
}
TYPICAL_SWITCHED: Final[dict[str, Json]] = {"cwp": False}
TYPICAL_ROUTED: Final[dict[str, Json]] = {
    "disableV4": False,
    "disableV6": True,
    "encryptOverlay": True,
    "overlayPreference": "IPv4",
    "vlanId": None,
}
TYPICAL_ADDRESSING: Final[dict[str, Json]] = {
    "cidrIp": None,
    "cidrPrefix": None,
    "gateway": None,
    "netmask": None,
}
TYPICAL_OSPF: Final[dict[str, Json]] = {"enabled": False}
TYPICAL_WAN: Final[dict[str, Json]] = {
    "natDirect": True,
    "edgeToEdgeEncryption": True,
    "segmentId": -1,
}
TYPICAL_LAN: Final[dict[str, Json]] = {
    "natDirect": False,
    "edgeToEdgeEncryption": False,
}
TYPICAL_BY_ROLE: Final[Mapping[PortRole, Mapping[str, Json]]] = {
    "wan": TYPICAL_WAN,
    "lan": TYPICAL_LAN,
}
ADDRESSING: Final[dict[Json, PortAddressing]] = {
    "DHCP": "dhcp",
    "STATIC": "static",
}
WIRE_ADDRESSING: Final[Mapping[PortAddressing, Json]] = {
    kind: wire for wire, kind in ADDRESSING.items()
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


def read_routed(label: str, raw: dict[str, Json], at: RowContext) -> Read[Interface]:
    """A routed port row as a LAN or WAN routed port, or why not."""
    row = typed(label, raw, _Routed)
    if isinstance(row, Unrepresentable):
        return row
    kind = role_and_addressing(label, raw)
    if isinstance(kind, Unrepresentable):
        return kind
    (role, overlay), addressing = kind
    if problem := (
        expect(
            label,
            raw,
            {**TYPICAL_ROUTED, **TYPICAL_BY_ROLE[role]},
            {**IF_PRESENT_ROUTED, **IF_PRESENT_BY_ROLE[role]},
        )
        or expect(f"{label} l2", row["l2"], TYPICAL_L2)
        or expect(f"{label} ospf", row["ospf"], TYPICAL_OSPF)
        or expect(
            f"{label} addressing",
            row["addressing"],
            TYPICAL_ADDRESSING,
            IF_PRESENT_ADDRESSING,
        )
    ):
        return problem
    if role == "wan":
        return Routed(mode="routed", role="wan", addressing=addressing, overlay=overlay)
    segment = at.segments.get(row["segmentId"])
    if segment is None:
        return Unrepresentable(f"{label}: segmentId {row['segmentId']} is no segment")
    return built(
        label,
        lambda: Routed(
            mode="routed", role="lan", addressing=addressing, segment=segment
        ),
    )
