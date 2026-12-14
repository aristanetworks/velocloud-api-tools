"""Reads of a profile's per-family port settings: switched, routed and disabled."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Final, Literal, TypedDict

from pyvelo.config.bindings.base import Binding, Names, Read, Unrepresentable
from pyvelo.config.bindings.helpers import (
    built,
    expect,
    module_data,
    rows_at,
    segment_ids,
    typed,
)
from pyvelo.config.bindings.vlans_get import vlan_names
from pyvelo.config.model.common import lan_ports
from pyvelo.config.model.profile import (
    Access,
    Disabled,
    Interface,
    ModelSettings,
    Routed,
    Trunk,
)
from pyvelo.config.snapshot import ProfileWire
from pyvelo.core.json import Json, is_dict, is_list, whole
from pyvelo.wire.families import FAMILIES, also_stored, ports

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
    "pingResponse": True,
    "vlanId": None,
}
IF_PRESENT_ROUTED: Final[dict[str, Json]] = {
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
class _Context:
    vlans: dict[int, tuple[str, ...]]
    segments: dict[int, str]


def _vlan_list(label: str, ids: Json, at: _Context) -> Read[tuple[str, ...]]:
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


def _switched(label: str, raw: dict[str, Json], at: _Context) -> Read[Interface]:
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
    label: str, value: Json, vlans: tuple[str, ...], at: _Context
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


def _routed(label: str, raw: dict[str, Json], at: _Context) -> Read[Interface]:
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


type _Reader = Callable[[str, dict[str, Json], _Context], Read[Interface]]


def _unmodelled(family: str, row: dict[str, Json]) -> bool:
    known = {port.name for port in ports(family)} | set(also_stored(family))
    return row.get("type") in UNMODELLED_TYPES or row.get("name") in known


def _family(family: str, block: dict[str, Json], at: _Context) -> Read[ModelSettings]:
    lan = lan_ports(family)
    rows: list[tuple[dict[str, Json], _Reader]] = [
        *((row, _switched) for row in rows_at(block, "lan", "interfaces")),
        *((row, _routed) for row in rows_at(block, "routedInterfaces")),
    ]
    found: dict[str, Interface] = {}
    for row, read in rows:
        port = row.get("name")
        label = f"models.{family} port {port}"
        if not isinstance(port, str) or port not in lan:
            if _unmodelled(family, row):
                continue
            return Unrepresentable(f"{label}: no {family} port has this name")
        if port in found:
            return Unrepresentable(f"{label}: listed twice")
        disabled = row.get("disabled") is True
        interface = Disabled(mode="disabled") if disabled else read(label, row, at)
        if isinstance(interface, Unrepresentable):
            return interface
        found[port] = interface
    if missing := [port for port in lan if port not in found]:
        return Unrepresentable(f"models.{family}: no row for {', '.join(missing)}")
    return built(
        f"models.{family}",
        lambda: ModelSettings(interfaces={port: found[port] for port in lan}),
    )


def _models(wire: ProfileWire, names: Names) -> Read[dict[str, ModelSettings]]:
    """The profile's port settings by family; one unreadable family holds them all."""
    del names
    models = module_data(wire, "deviceSettings").get("models")
    blocks = models if is_dict(models) else {}
    if unknown := sorted(set(blocks) - FAMILIES):
        return Unrepresentable(f"models: no known device family {', '.join(unknown)}")
    at = _Context(vlan_names(wire), segment_ids(wire))
    found: dict[str, ModelSettings] = {}
    for family, block in sorted(blocks.items()):
        settings = _family(family, block if is_dict(block) else {}, at)
        if isinstance(settings, Unrepresentable):
            return settings
        found[family] = settings
    return found


INTERFACES: Final = Binding[ProfileWire, dict[str, ModelSettings]](
    "models", _models, "deviceSettings"
)
