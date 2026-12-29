"""Reads of an edge's own addresses on its ports, and of the ports it takes over."""

from collections.abc import Collection, Mapping
from typing import Final, TypedDict

from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import (
    PerKey,
    Read,
    Unrepresentable,
)
from pyvelo.manage.bindings.helpers import (
    NOT_YET,
    as_object,
    expect,
    module_data,
    overrides,
    rows_at,
    segment_ids,
    typed,
    unread_key,
)
from pyvelo.manage.bindings.interface_rows import (
    TYPICAL_ADDRESSING,
    RowContext,
    is_not_listed,
)
from pyvelo.manage.bindings.interfaces_put import ROUTED
from pyvelo.manage.bindings.override_rows import (
    profile_row,
    read_address,
    read_override,
)
from pyvelo.manage.bindings.resources_get import edge_family
from pyvelo.manage.bindings.switched_rows import (
    capability_refusal,
    edge_routed_overrides,
    edge_switched_rows,
    port_vlan_names,
    profile_switched_row,
    read_switched_override,
)
from pyvelo.manage.model.common import lag_ports, lan_ports, ports_not_listed
from pyvelo.manage.model.edge_overrides import EdgeInterface, PortOverride
from pyvelo.manage.model.profile import Interface, takes_edge_address
from pyvelo.manage.snapshot import EdgeWire
from pyvelo.wire.row_tables import ROUTED_ROW, meanings

_ADDRESSING_KEYS: Final = tuple(
    key for key in ROUTED_ROW if key.path[0] == "addressing"
)


class _EdgeRouted(TypedDict):
    name: str
    override: Json
    addressing: dict[str, Json]


def read_port(label: str, raw: dict[str, Json], made: Interface) -> Read[EdgeInterface]:
    """The edge's own address on routed row *raw*, whose profile port is *made*.

    The profile's addressing type decides, as in the VCO; the row's is not read.
    """
    meant = meanings(raw, ROUTED_ROW)
    row = typed(label, meant, _EdgeRouted)
    if isinstance(row, Unrepresentable):
        return row
    if problem := overrides(label, row["override"]) or unread_key(
        label, meant, _ADDRESSING_KEYS
    ):
        return problem
    if takes_edge_address(made):
        return read_address(label, row["addressing"])
    return EdgeInterface()


def _states_nothing(raw: Mapping[str, Json], *, known: bool, readable: bool) -> bool:
    """Whether row *raw* can be left out: it inherits, and its address is not used.

    The VCO drops an inherited row of a port its profile lacks, one not *known*.
    """
    meant = meanings(raw, ROUTED_ROW)
    if meant["override"] is not False:
        return False
    if not known:
        return True
    return not readable and not (
        unread_key("", meant, _ADDRESSING_KEYS)
        or expect("", as_object(meant.get("addressing")), TYPICAL_ADDRESSING)
    )


def edge_interfaces(
    wire: EdgeWire,
    profile: Read[Mapping[str, Interface]],
    taken: PerKey[PortOverride],
    lag_of: Mapping[str, Read[str]],
) -> PerKey[EdgeInterface]:
    """Every port of the edge's family with its own address, but those taken over.

    A port that joins a LAG, by *lag_of*, is stated there alone. A port whose
    take-over the edge's overrides cannot state is held here too.
    """
    family = edge_family(wire)
    if isinstance(family, Unrepresentable):
        return family
    if isinstance(taken, Unrepresentable):
        return taken
    lan = lan_ports(family)
    found = _addresses(wire, family, profile, {*taken, *lag_of})
    if isinstance(found, Unrepresentable):
        return found
    result: dict[str, Read[EdgeInterface]] = dict(found)
    for port in lan:
        override = taken.get(port)
        if isinstance(override, Unrepresentable):
            result[port] = Unrepresentable(
                f"port {port} is taken over: {override.reason}"
            )
        elif override is None and port not in {*result, *lag_of}:
            result[port] = EdgeInterface()
    return result


def _addresses(
    wire: EdgeWire,
    family: str,
    profile: Read[Mapping[str, Interface]],
    taken: Collection[str],
) -> Read[dict[str, EdgeInterface]]:
    lan, not_listed = lan_ports(family), ports_not_listed(family)
    readable = not isinstance(profile, Unrepresentable)
    found: dict[str, EdgeInterface] = {}
    for raw in rows_at(module_data(wire, "deviceSettings"), *ROUTED):
        port = raw.get("name")
        if is_not_listed(raw, not_listed) or port in taken:
            continue
        if _states_nothing(raw, known=port in lan, readable=readable):
            continue
        label = f"port {port}"
        if not isinstance(port, str) or port not in lan:
            return Unrepresentable(f"{label}: no {family} port has this name")
        if port in found:
            return Unrepresentable(f"{label}: listed twice")
        if isinstance(profile, Unrepresentable):
            return Unrepresentable(f"{label}: {profile.reason}")
        interface = read_port(label, raw, profile[port])
        if isinstance(interface, Unrepresentable):
            return interface
        found[port] = interface
    return found


def override_ports(
    wire: EdgeWire, lag_of: Mapping[str, Read[str]]
) -> PerKey[PortOverride]:
    """Read routed takeovers and switched rows, holding duplicates across both.

    LAGs are read elsewhere; a port joining one, by *lag_of*, is held with it here.
    """
    family = edge_family(wire)
    if isinstance(family, Unrepresentable):
        return family
    data = module_data(wire, "deviceSettings")
    routed = edge_routed_overrides(data)
    switched = edge_switched_rows(data)
    segments = segment_ids(wire)
    at = RowContext(port_vlan_names(wire), {})
    lan, not_listed = lan_ports(family), ports_not_listed(family)
    lags = lag_ports(family)
    found: dict[str, Read[PortOverride]] = {
        port: lag for port, lag in lag_of.items() if isinstance(lag, Unrepresentable)
    }
    for kind, rows in (("routed", routed), ("switched", switched)):
        for raw in rows:
            port = raw.get("name")
            if not isinstance(port, str):
                return Unrepresentable(f"an override row's name is {port!r}")
            label = f"port {port}"
            if port in lag_of or port in lags:
                continue
            if port in found:
                found[port] = Unrepresentable(f"{label}: listed twice")
            elif is_not_listed(raw, not_listed) or port not in lan:
                found[port] = Unrepresentable(
                    f"{label}: overriding a port that is not wired or SFP {NOT_YET}"
                )
            elif kind == "routed":
                reason = capability_refusal(wire, family, port, "routed")
                found[port] = (
                    Unrepresentable(f"{label}: {reason}")
                    if reason
                    else read_override(
                        label,
                        raw,
                        profile_row(wire, family, port),
                        segments,
                        of=lan[port].type,
                    )
                )
            elif (made := profile_switched_row(wire, family, port)) is not None:
                found[port] = read_switched_override(label, raw, made, at)
            else:
                reason = capability_refusal(wire, family, port, "switched")
                found[port] = Unrepresentable(f"{label}: {reason}")
    return found
