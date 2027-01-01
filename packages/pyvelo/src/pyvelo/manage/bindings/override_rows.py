"""An edge's routed rows that take over a profile port, or give it back: built and read.

Take-over row: the profile's row for the port with the take-over keys it lacks
    added, `override: true`, and the override's side, addressing, segment and
    edge values; only `vnfInsertion` depends on the device family.
    It keeps the edge's DHCP server settings. A port the edge addresses for the
    first time gets a DHCP server that is off; the next save completes its keys.
Inherited row: the profile's row for the port, `override: false`, with the
    edge's own address and DHCP server settings; a DHCP server block the
    take-over added is dropped.
"""

from collections.abc import Callable, Mapping
from ipaddress import IPv4Address, IPv4Interface
from typing import TypedDict

from pyvelo.core.json import Json, copy_json, dig, is_dict, merged, same_json, whole
from pyvelo.manage.bindings.base import Read, Unrepresentable
from pyvelo.manage.bindings.desired import PutError
from pyvelo.manage.bindings.helpers import (
    NOT_YET,
    as_object,
    built,
    edge_profile_data,
    expect,
    ipv4_interface,
    named_row,
    override_change,
    rows_at,
    typed,
    unread_key,
)
from pyvelo.manage.bindings.interface_rows import (
    ADDRESSING,
    TYPICAL_ADDRESSING,
    WAN_SEGMENT_ID,
    WIRE_ADDRESSING,
    StatedPort,
    port_overlay,
    read_routed_port,
    set_setting,
    wire_overlay,
    wire_settings,
)
from pyvelo.manage.bindings.interfaces_put import ROUTED
from pyvelo.manage.bindings.put_helpers import stamped
from pyvelo.manage.flatten import FieldPath, render_value
from pyvelo.manage.model.edge_overrides import (
    AnyRoutedOverride,
    EdgeInterface,
    RoutedLanOverride,
    RoutedWanOverride,
)
from pyvelo.manage.model.profile import Disabled
from pyvelo.manage.snapshot import EdgeWire
from pyvelo.wire.families import PortType, states_vnf_insertion
from pyvelo.wire.routed_rows import (
    DEFAULT_LACP,
    EDGE_DHCP,
    IGNORED,
    OVERLAYS,
    WanOverlay,
)
from pyvelo.wire.row_tables import ROUTED_ROW, meanings
from pyvelo.wire.take_over import TAKE_OVER, TAKE_OVER_DROPS, TAKE_OVER_OF


class _Addressing(TypedDict):
    type: str
    cidrIp: str | None
    cidrPrefix: int | str | None
    gateway: str | int | None
    netmask: str | None


class _StatedOverride(StatedPort):
    """What a routed row that takes over a port states for either side."""

    address: IPv4Interface | None
    gateway: IPv4Address | None


def profile_row(
    wire: EdgeWire, family: str, port: str, *, rows: tuple[str, ...] = ROUTED
) -> dict[str, Json] | None:
    """The row of *port* in the profile's *rows* for *family*, if it has one."""
    data = edge_profile_data(wire, "deviceSettings")
    return named_row(rows_at(data, "models", family, *rows), port)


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
    # The UI's second save of an address stores the first one's null options as [].
    if is_dict(server := row.get("dhcpServer")) and server.get("options") is None:
        server["options"] = []


def _v6_server_completed(row: dict[str, Json]) -> None:
    # The UI's second save of an address adds these to the IPv6 DHCP server.
    path = ("v6Detail", "dhcpServer")
    if is_dict(server := dig(row, *path)):
        first = stamped("edge_routed_first_address")
        for key in ("ip", "options", "prefixDelegation"):
            _ = server.setdefault(key, dig(first, *path, key))


def with_vnf_insertion(row: Mapping[str, Json], family: str) -> dict[str, Json]:
    """Take-over *row*, with VNF insertion off where *family* has it and it is unset."""
    stated: dict[str, Json] = (
        {"vnfInsertion": False} if states_vnf_insertion(family) else {}
    )
    return stated | dict(row)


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
        elif given_back:
            row.pop(key, None)
    for path in EDGE_DHCP:
        *parent, key = path
        source, target = dig(dict(stored), *parent), dig(row, *parent)
        if not is_dict(source) or key not in source or not is_dict(target):
            continue
        if not (given_back and _added_by_take_over(path, source[key])):
            target[key] = copy_json(source[key])


def _taken_over(made: Mapping[str, Json], *, of: PortType) -> dict[str, Json]:
    """Profile row *made* with the keys that every take-over adds and drops."""
    row = merged(merged(made, TAKE_OVER), TAKE_OVER_OF.get(of, {}))
    *parent, dropped = TAKE_OVER_DROPS
    if is_dict(under := dig(row, *parent)):
        under.pop(dropped, None)
    return row | {"override": True, "disabled": False}


def disabled_row(
    made: Mapping[str, Json], *, of: PortType, stored: Mapping[str, Json]
) -> dict[str, Json]:
    """The row that takes profile row *made* over to disable it, over edge *stored*."""
    row = _taken_over(made, of=of) | {"disabled": True}
    _keep_edge_local(row, stored, given_back=False)
    return row


def override_row(
    made: Mapping[str, Json],
    port: AnyRoutedOverride,
    segment_id: int,
    *,
    of: PortType,
    stored: Mapping[str, Json],
) -> dict[str, Json]:
    """The take-over row of profile row *made* stating *port*, over edge *stored*."""
    row = _taken_over(made, of=of)
    own_dhcp = "dhcpServer" in stored
    if not own_dhcp and port.address is not None:
        first = stamped("edge_routed_first_address")
        row = merged(row, {"dhcpServer": first["dhcpServer"]})
    row |= {
        "segmentId": segment_id,
        "wanOverlay": wire_overlay(port),
    }
    for keys in wire_settings(port):
        for path, value in keys.items():
            set_setting(row, path, value)
    # The VCO shows an override without the key as having no description.
    row.pop("description", None)
    if port.description:
        row["description"] = port.description
    if is_dict(v6 := row.get("v6Detail")):
        v6["wanOverlay"] = OVERLAYS[port.mode]
    addressing = row["addressing"]
    if not is_dict(addressing):
        addressing = row["addressing"] = {}
    addressing["type"] = WIRE_ADDRESSING[port.addressing]
    address_row(addressing, port)
    _keep_edge_local(row, stored, given_back=False)
    if own_dhcp:
        _options_listed(row)
        if port.address is not None:
            _v6_server_completed(row)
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


def take_over_refusal(row: Mapping[str, Json]) -> str | None:
    """Why routed row *row* cannot be taken over, or None when it can."""
    if (tag := row.get("vlanId")) is not None:
        return f"a VLAN tag (vlanId {render_value(tag)}) {NOT_YET}"
    if row.get("subinterfaces"):
        return f"a port with subinterfaces {NOT_YET}"
    if "lacp" in row and not same_json(row["lacp"], DEFAULT_LACP):
        return f"a LAG with LACP settings of its own {NOT_YET}"
    return None


def hidden_refusal(made: Mapping[str, Json]) -> str | None:
    """Why the row *made* of a port that a profile does not show cannot be taken over.

    A take-over copies every key of it, and no profile states those not read.
    """
    problem = unread_key(
        "its row in the profile", meanings(made, ROUTED_ROW), ROUTED_ROW
    )
    return None if problem is None else problem.reason


def _takes_over(
    label: str, row: Mapping[str, Json], made: Mapping[str, Json] | None
) -> Read[Mapping[str, Json]]:
    """Profile row *made* that edge row *row* takes over, or why it cannot be read."""
    if made is None:
        return Unrepresentable(f"{label}: the profile has no routed row for this port")
    if reason := take_over_refusal(row):
        return Unrepresentable(f"{label}: {reason}")
    return made


def read_disabled(
    label: str,
    row: Mapping[str, Json],
    made: Mapping[str, Json] | None,
    *,
    of: PortType,
) -> Read[Disabled]:
    """Edge row *row*, which takes profile row *made* over to disable it, or why not."""
    profile = _takes_over(label, row, made)
    if isinstance(profile, Unrepresentable):
        return profile
    expected = disabled_row(profile, of=of, stored=row)
    return override_change(
        f"{label}, disabled with settings of its own",
        row,
        expected,
        ROUTED_ROW,
        ignored=IGNORED,
    ) or Disabled(mode="disabled")


def read_override_as[P: AnyRoutedOverride](  # noqa: PLR0913 (the row, and what it builds)
    label: str,
    row: Mapping[str, Json],
    made: Mapping[str, Json] | None,
    segments: Mapping[int, str],
    *,
    of: PortType,
    wan: Callable[[WanOverlay, _StatedOverride], P],
    lan: Callable[[str, _StatedOverride], P],
) -> Read[P]:
    """Edge row *row*, which takes over profile row *made*, as *wan* or *lan* builds it.

    Or why it cannot be read.
    """
    profile = _takes_over(label, row, made)
    if isinstance(profile, Unrepresentable):
        return profile
    meant = meanings(row, ROUTED_ROW)
    addressing = as_object(meant.get("addressing"))
    static = ADDRESSING.get(addressing.get("type")) == "static"
    own = read_address(label, addressing) if static else EdgeInterface()
    if isinstance(own, Unrepresentable):
        return own
    side = port_overlay(label, meant)
    if isinstance(side, Unrepresentable):
        return side

    def with_address(stated: StatedPort) -> _StatedOverride:
        return _StatedOverride(address=own.address, gateway=own.gateway, **stated)

    port = read_routed_port(
        label,
        meant,
        side,
        segments,
        wan=lambda overlay, stated: wan(overlay, with_address(stated)),
        lan=lambda segment, stated: lan(segment, with_address(stated)),
    )
    if isinstance(port, Unrepresentable):
        return port
    segment_id = whole(meant["segmentId"]) if port.mode == "lan" else None
    try:
        expected = override_row(
            profile,
            port,
            WAN_SEGMENT_ID if segment_id is None else segment_id,
            of=of,
            stored=row,
        )
    except PutError as error:
        return Unrepresentable(str(error))
    as_stored = copy_json(dict(row))
    _options_listed(as_stored)
    return (
        override_change(label, as_stored, expected, ROUTED_ROW, ignored=IGNORED) or port
    )


def read_override(
    label: str,
    row: Mapping[str, Json],
    made: Mapping[str, Json] | None,
    segments: Mapping[int, str],
    *,
    of: PortType,
) -> Read[AnyRoutedOverride]:
    """Edge row *row*, which takes over profile row *made*, or why not."""
    return read_override_as(
        label,
        row,
        made,
        segments,
        of=of,
        wan=lambda overlay, stated: RoutedWanOverride(
            mode="wan", overlay=overlay, **stated
        ),
        lan=lambda segment, stated: RoutedLanOverride(
            mode="lan", segment=segment, **stated
        ),
    )
