"""Reads of one profile port row, switched or routed, and the tables they check."""

from dataclasses import dataclass
from typing import Final, Literal, TypedDict

from pyvelo.config.bindings.base import Read, Unrepresentable
from pyvelo.config.bindings.helpers import built, expect, typed
from pyvelo.config.model.profile import Access, Interface, Routed, Trunk
from pyvelo.core.json import Json, is_list, whole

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
IF_PRESENT_ROUTED: Final[dict[str, Json]] = {
    # The VCO UI shows a routed port's absent pingResponse as on, unlike a VLAN's.
    "pingResponse": True,
    "dnsProxy": False,
    "trusted": False,
    "rpf": "SPECIFIC",
    "slaveInterfaces": [],
    "evdslModemAttached": False,
    "vnfInsertion": False,
    "radiusAuthentication": {"aclCheck": False, "enabled": False, "macBypass": []},
}
TYPICAL_ADDRESSING: Final[dict[str, Json]] = {
    "cidrIp": None,
    "cidrPrefix": None,
    "gateway": None,
    "netmask": None,
}
IF_PRESENT_ADDRESSING: Final[dict[str, Json]] = {
    "interfaceAddress": None,
    "tagLogicalId": None,
}
TYPICAL_OSPF: Final[dict[str, Json]] = {"enabled": False}
TYPICAL_WAN: Final[dict[str, Json]] = {
    "natDirect": True,
    "edgeToEdgeEncryption": True,
    "segmentId": -1,
}
IF_PRESENT_WAN: Final[dict[str, Json]] = {
    "advertise": False,
    "underlayAccounting": True,
}
TYPICAL_LAN: Final[dict[str, Json]] = {
    "natDirect": False,
    "edgeToEdgeEncryption": False,
}
IF_PRESENT_LAN: Final[dict[str, Json]] = {
    "advertise": True,
    "underlayAccounting": False,
}
ROLES: Final[dict[Json, Literal["lan", "wan"]]] = {
    "AUTO_DISCOVERED": "wan",
    "DISABLED": "lan",
}
ADDRESSING: Final[dict[Json, Literal["dhcp", "static"]]] = {
    "DHCP": "dhcp",
    "STATIC": "static",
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


def read_switched(label: str, raw: dict[str, Json], at: RowContext) -> Read[Interface]:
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


def _role_and_addressing(
    label: str, row: _Routed
) -> Read[tuple[Literal["lan", "wan"], Literal["dhcp", "static"]]]:
    role = ROLES.get(row["wanOverlay"])
    addressing = ADDRESSING.get(row["addressing"].get("type"))
    if role is None:
        return Unrepresentable(f"{label}: wanOverlay is {row['wanOverlay']}")
    if addressing is None:
        shown = row["addressing"].get("type")
        return Unrepresentable(f"{label}: addressing.type is {shown}")
    return role, addressing


def read_routed(label: str, raw: dict[str, Json], at: RowContext) -> Read[Interface]:
    """A routed port row as a LAN or WAN routed port, or why not."""
    row = typed(label, raw, _Routed)
    if isinstance(row, Unrepresentable):
        return row
    kind = _role_and_addressing(label, row)
    if isinstance(kind, Unrepresentable):
        return kind
    role, addressing = kind
    typical, if_present = (
        (TYPICAL_WAN, IF_PRESENT_WAN)
        if role == "wan"
        else (TYPICAL_LAN, IF_PRESENT_LAN)
    )
    if problem := (
        expect(
            label,
            raw,
            {**TYPICAL_ROUTED, **typical},
            {**IF_PRESENT_ROUTED, **if_present},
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
        return Routed(mode="routed", role="wan", addressing=addressing)
    segment = at.segments.get(row["segmentId"])
    if segment is None:
        return Unrepresentable(f"{label}: segmentId {row['segmentId']} is no segment")
    return built(
        label,
        lambda: Routed(
            mode="routed", role="lan", addressing=addressing, segment=segment
        ),
    )
