"""An edge's routed rows that take over a profile port, or give it back: built and read.

Take-over row: the profile's row for the port with the take-over keys it lacks
    added, `override: true`, and the override's role, addressing, segment and
    edge values; the same rule on every device family.
    It keeps the edge's DHCP server settings; a port the edge addresses for
    the first time gets the DHCP server keys of a first address.
Inherited row: the profile's row for the port, `override: false`, with the
    edge's own address and DHCP server settings; a DHCP server block the
    take-over added is dropped.
"""

from collections.abc import Mapping
from ipaddress import IPv4Address
from typing import Final, Literal, NamedTuple, TypedDict

from pyvelo.config.bindings.base import Read, Unrepresentable
from pyvelo.config.bindings.helpers import (
    built,
    edge_profile_data,
    expect,
    ipv4_interface,
    rows_at,
    typed,
)
from pyvelo.config.bindings.interface_rows import (
    ADDRESSING,
    TYPICAL_ADDRESSING,
    TYPICAL_BY_ROLE,
)
from pyvelo.config.bindings.put_helpers import fill_absent, stamped
from pyvelo.config.flatten import FieldPath, render_path, render_value
from pyvelo.config.model.common import lan_ports
from pyvelo.config.model.edge_overrides import EdgeInterface, RoutedOverride
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import ABSENT, Json, Value, copy_json, dig, is_dict, same_json
from pyvelo.wire.routed_rows import (
    EDGE_DHCP,
    IF_PRESENT_BY_ROLE,
    IGNORED,
    OVERLAYS,
    PORT_OVERLAYS,
    SFP_TYPE,
    TAKE_OVER,
    TAKE_OVER_DROPS,
    WAN_OVERLAYS,
    PortOverlay,
    is_lag,
)

_WIRE_ADDRESSING: Final[Mapping[Literal["dhcp", "static"], Json]] = {
    kind: wire for wire, kind in ADDRESSING.items()
}
_NOT_YET: Final = "is not supported yet"


class _Addressing(TypedDict):
    type: str
    cidrIp: str | None
    cidrPrefix: int | str | None
    gateway: str | int | None
    netmask: str | None


def profile_row(wire: EdgeWire, family: str, port: str) -> dict[str, Json] | None:
    """The routed row of *port* in the profile's block for *family*, if it has one."""
    data = edge_profile_data(wire, "deviceSettings")
    rows = rows_at(data, "models", family, "routedInterfaces")
    return next((row for row in rows if row.get("name") == port), None)


def is_sfp(family: str, port: str) -> bool:
    """Whether *port* of *family* is an SFP port."""
    found = lan_ports(family).get(port)
    return found is not None and found.type == "sfp"


def address_row(addressing: dict[str, Json], interface: EdgeInterface) -> None:
    """Set *addressing*'s address and gateway, in place, to *interface*'s."""
    address = interface.address
    addressing |= {
        "cidrIp": None if address is None else str(address.ip),
        "cidrPrefix": None if address is None else address.network.prefixlen,
        "netmask": None if address is None else str(address.netmask),
        "gateway": None if interface.gateway is None else str(interface.gateway),
    }


def read_address(label: str, raw: Mapping[str, Json]) -> Read[EdgeInterface]:
    """The static address and gateway *raw* addressing holds; none when unset."""
    addressing = typed(label, raw, _Addressing)
    if isinstance(addressing, Unrepresentable):
        return addressing
    return _address(label, addressing)


def _address(label: str, addressing: _Addressing) -> Read[EdgeInterface]:
    ip, prefix = addressing["cidrIp"], addressing["cidrPrefix"]
    if ip is None and prefix is None:
        if problem := expect(label, addressing, TYPICAL_ADDRESSING):
            return problem
        return EdgeInterface()
    address = ipv4_interface(label, ip, prefix)
    if isinstance(address, Unrepresentable):
        return address
    if addressing["netmask"] != str(address.netmask):
        return Unrepresentable(
            f"{label}: netmask is {addressing['netmask']}, not {address.netmask}"
        )
    gateway = addressing["gateway"]
    try:
        via = None if gateway is None else IPv4Address(gateway)
    except ValueError:
        return Unrepresentable(f"{label}: gateway {gateway} is not an IPv4 address")
    return built(label, lambda: EdgeInterface(address=address, gateway=via))


def _options_listed(row: dict[str, Json]) -> None:
    # The UI's take-over stores the first address's null DHCP options as [].
    if is_dict(server := row.get("dhcpServer")) and server.get("options") is None:
        server["options"] = []


def _added_by_take_over(path: FieldPath, value: Json) -> bool:
    first = stamped("edge_routed_first_address")
    added = [dig(first, *path), dig(dict(TAKE_OVER), *path)]
    if is_dict(server := added[0]) and "options" in server:
        added.append({**server, "options": []})
    return any(same_json(value, one) for one in added)


def _keep_edge_local(
    row: dict[str, Json], stored: Mapping[str, Json], *, given_back: bool
) -> None:
    for key in IGNORED:
        if key in stored:
            row[key] = copy_json(stored[key])
        else:
            row.pop(key, None)
    for path in EDGE_DHCP:
        *parent, key = path
        source, target = dig(dict(stored), *parent), dig(row, *parent)
        if not is_dict(source) or key not in source or not is_dict(target):
            continue
        if not (given_back and _added_by_take_over(path, source[key])):
            target[key] = copy_json(source[key])


def override_row(
    made: Mapping[str, Json],
    port: RoutedOverride,
    segment_id: int,
    *,
    sfp: bool,
    stored: Mapping[str, Json],
) -> dict[str, Json]:
    """The take-over row of profile row *made* stating *port*, over edge *stored*."""
    row = copy_json(dict(made))
    fill_absent(row, TAKE_OVER)
    if sfp:
        fill_absent(row, SFP_TYPE)
    *parent, dropped = TAKE_OVER_DROPS
    if is_dict(under := dig(row, *parent)):
        under.pop(dropped, None)
    own_dhcp = "dhcpServer" in stored
    if not own_dhcp and port.address is not None:
        fill_absent(row, stamped("edge_routed_first_address"))
    row |= {
        **TYPICAL_BY_ROLE[port.role],
        **IF_PRESENT_BY_ROLE[port.role],
        "override": True,
        "wanOverlay": WAN_OVERLAYS[PortOverlay(port.role, port.overlay)],
    }
    if port.role == "lan":
        row["segmentId"] = segment_id
    if is_dict(v6 := row.get("v6Detail")):
        v6["wanOverlay"] = OVERLAYS[port.role]
    addressing = row["addressing"]
    if not is_dict(addressing):
        addressing = row["addressing"] = {}
    addressing["type"] = _WIRE_ADDRESSING[port.addressing]
    address_row(addressing, port)
    _keep_edge_local(row, stored, given_back=False)
    if own_dhcp or port.address is not None:
        _options_listed(row)
    return row


def inherited_row(
    made: Mapping[str, Json], interface: EdgeInterface, *, stored: Mapping[str, Json]
) -> dict[str, Json]:
    """Profile row *made* given back to the profile, with the edge's own address."""
    row = copy_json(dict(made))
    row.pop("subinterfaces", None)
    row["override"] = False
    if interface.address is not None and is_dict(addressing := row.get("addressing")):
        address_row(addressing, interface)
    _keep_edge_local(row, stored, given_back=True)
    return row


def _first_difference(
    found: Value, made: Value, at: FieldPath = ()
) -> tuple[FieldPath, Value, Value] | None:
    if is_dict(found) and is_dict(made):
        for key in sorted(found.keys() | made.keys()):
            if not at and key in IGNORED:
                continue
            inner = found.get(key, ABSENT), made.get(key, ABSENT)
            if difference := _first_difference(*inner, (*at, key)):
                return difference
        return None
    return None if same_json(found, made) else (at, found, made)


def take_over_refusal(row: Mapping[str, Json]) -> str | None:
    """Why routed row *row* cannot be taken over, or None when it can."""
    if is_lag(row):
        return f"overriding a LAG port {_NOT_YET}"
    if (tag := row.get("vlanId")) is not None:
        return f"a VLAN tag (vlanId {render_value(tag)}) {_NOT_YET}"
    if row.get("subinterfaces"):
        return f"a port with subinterfaces {_NOT_YET}"
    return None


class _Stated(NamedTuple):
    overlay: PortOverlay
    addressing: Literal["dhcp", "static"]
    segment_id: int
    segment: str | None
    own: EdgeInterface


def _stated(
    label: str, row: Mapping[str, Json], segments: Mapping[int, str]
) -> Read[_Stated]:
    raw = row.get("addressing")
    addressing = raw if is_dict(raw) else {}
    kind = ADDRESSING.get(addressing.get("type"))
    if kind is None:
        shown = render_value(addressing.get("type", ABSENT))
        return Unrepresentable(f"{label}: addressing.type {shown} {_NOT_YET}")
    overlay = PORT_OVERLAYS.get(row.get("wanOverlay"))
    if overlay is None:
        shown = render_value(row.get("wanOverlay", ABSENT))
        return Unrepresentable(f"{label}: wanOverlay {shown} {_NOT_YET}")
    role = overlay.role
    segment_id = row.get("segmentId")
    if not isinstance(segment_id, int) or (
        role == "lan" and segment_id not in segments
    ):
        shown = render_value(row.get("segmentId", ABSENT))
        return Unrepresentable(f"{label}: segmentId {shown} is no segment")
    segment = segments[segment_id] if role == "lan" else None
    own = read_address(label, addressing) if kind == "static" else EdgeInterface()
    if isinstance(own, Unrepresentable):
        return own
    return _Stated(overlay, kind, segment_id, segment, own)


def read_override(
    label: str,
    row: Mapping[str, Json],
    made: Mapping[str, Json] | None,
    segments: Mapping[int, str],
    *,
    sfp: bool,
) -> Read[RoutedOverride]:
    """Edge row *row*, which takes over profile row *made*, or why not."""
    if made is None:
        return Unrepresentable(f"{label}: the profile has no routed row for this port")
    if reason := take_over_refusal(row):
        return Unrepresentable(f"{label}: {reason}")
    stated = _stated(label, row, segments)
    if isinstance(stated, Unrepresentable):
        return stated
    port = built(
        label,
        lambda: RoutedOverride(
            mode="routed",
            role=stated.overlay.role,
            overlay=stated.overlay.overlay,
            addressing=stated.addressing,
            segment=stated.segment,
            address=stated.own.address,
            gateway=stated.own.gateway,
        ),
    )
    if isinstance(port, Unrepresentable):
        return port
    expected = override_row(made, port, stated.segment_id, sfp=sfp, stored=row)
    as_stored = copy_json(dict(row))
    _options_listed(as_stored)
    if difference := _first_difference(as_stored, expected):
        path, found, wanted = difference
        return Unrepresentable(
            f"{label}: {render_path(path)} is {render_value(found)}, not"
            f" {render_value(wanted)}; an override that changes it {_NOT_YET}"
        )
    return port
