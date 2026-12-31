"""An edge's VLAN rows that take over a profile VLAN or stand alone: built and read.

Own keys: the keys of a VLAN row holding the edge's address and DHCP pool.
Take-over row: the profile's row with the override's settings, own keys and fixed
    IPs, the three override flags and `angularUpdate` true; `interfaces` kept, and
    without a DHCP server also the stored fixed IPs, lease and options.
Local row: a take-over row over a new per-edge row with the VLAN's name and ID.
Inherited row: the profile's row, the three flags false, the edge's own keys, fixed
    IPs and `interfaces` kept.
"""

from collections.abc import Iterable, Mapping
from ipaddress import IPv4Interface, IPv4Network
from typing import Final, NotRequired, TypedDict

from pyvelo.core.json import Json, copy_json, dig, is_dict, whole
from pyvelo.manage.bindings.base import Read, Unrepresentable
from pyvelo.manage.bindings.helpers import (
    as_object,
    built,
    ipv4_interface,
    listed,
    override_change,
    read_each,
    typed,
    unknown_key,
)
from pyvelo.manage.bindings.put_helpers import stamped
from pyvelo.manage.bindings.vlan_dhcp_get import SERVER_KEYS, DhcpPool, dhcp_pool
from pyvelo.manage.bindings.vlan_dhcp_put import dhcp_table
from pyvelo.manage.bindings.vlans_get import read_vlan
from pyvelo.manage.flatten import render_value
from pyvelo.manage.model.common import SegmentName
from pyvelo.manage.model.edge_vlans import (
    EdgeVlan,
    FixedIp,
    Pool,
    VlanOverride,
    default_pool,
)
from pyvelo.manage.model.vlan import Dhcp, DhcpServer, Vlan, VlanSettings
from pyvelo.wire.row_tables import BLOCK_OFF, VLAN_ROW, meanings

OWN_KEYS: Final = ("cidrIp", "cidrPrefix", *DhcpPool.WIRE_KEYS)
_EDGE_KEYS: Final = (*OWN_KEYS, "fixedIp", "interfaces")
_FLAGGED: Final[Mapping[str, Json]] = {"dhcp": {}, "ospf": BLOCK_OFF}
"""Each block with an override flag of its own, and what a row without it gets."""
_SAVE_MARKER: Final = "angularUpdate"
"""The key a VCO UI save sets to true on a row; it has no effect."""
_LOCAL_V6_PREFIX: Final = ("v6Detail", "addressing", "cidrPrefix")
_UI_LOCAL_V6_PREFIX: Final = 64
"""The IPv6 prefix length the VCO UI stores on a new edge-only VLAN row."""


def own_keys(vlan: EdgeVlan) -> dict[str, Json]:
    """The own keys of a row addressed as *vlan*: address, netmask and pool."""
    length = vlan.address.network.prefixlen
    pool = vlan.pool
    found = (
        dhcp_pool(length)
        if pool is None
        else DhcpPool(str(vlan.address.netmask), pool.start, pool.size, pool.reserved)
    )
    return {"cidrIp": str(vlan.address.ip), "cidrPrefix": length, **found.wire()}


def fixed_ip_rows(fixed: tuple[FixedIp, ...]) -> list[Json]:
    """The `fixedIp` rows of *fixed*, as a VLAN row stores them."""
    return [
        {"macAddress": f.mac, "lanIp": str(f.address), "description": f.description}
        for f in fixed
    ]


def _flagged(row: dict[str, Json], *, on: bool) -> None:
    row["override"] = on
    for key, lacking in _FLAGGED.items():
        row[key] = as_object(copy_json(row.get(key, lacking))) | {"override": on}


def _settings(row: dict[str, Json], vlan: VlanSettings, segment_id: int) -> None:
    row |= {
        "segmentId": segment_id,
        "dnsProxy": vlan.dns_proxy,
        "advertise": vlan.advertise,
    }
    # The VCO UI shows an absent or null pingResponse as off.
    if (row.get("pingResponse") is True) != vlan.ping_response:
        row["pingResponse"] = vlan.ping_response
    row["dhcp"] = dhcp_table(as_object(row.get("dhcp")), vlan.dhcp)


def taken_over_row(
    made: Mapping[str, Json],
    vlan: VlanOverride,
    segment_id: int,
    *,
    stored: Mapping[str, Json],
) -> dict[str, Json]:
    """Profile VLAN row *made* taken over as *vlan*, over the edge's *stored* row."""
    row = copy_json(dict(made))
    _settings(row, vlan, segment_id)
    row |= own_keys(vlan)
    if isinstance(vlan.dhcp, DhcpServer):
        row["fixedIp"] = fixed_ip_rows(vlan.fixed)
    else:
        if "fixedIp" in stored:
            row["fixedIp"] = copy_json(stored["fixedIp"])
        if is_dict(own := stored.get("dhcp")):
            table = as_object(row["dhcp"])
            row["dhcp"] = {
                key: value for key, value in table.items() if key not in SERVER_KEYS
            } | {key: copy_json(own[key]) for key in SERVER_KEYS if key in own}
    if "interfaces" in stored:
        row["interfaces"] = copy_json(stored["interfaces"])
    _flagged(row, on=True)
    row[_SAVE_MARKER] = True
    return row


def local_base(name: str, vlan_id: int, stored: Mapping[str, Json]) -> dict[str, Json]:
    """The row a local VLAN is built on: a new per-edge row, named, with its ID."""
    row = stamped("per_edge_vlan_row") | {"name": name, "vlanId": vlan_id}
    *parents, prefix = _LOCAL_V6_PREFIX
    own = as_object(dig(dict(stored), *parents))
    as_object(dig(row, *parents))[prefix] = own.get(prefix, _UI_LOCAL_V6_PREFIX)
    return row


def inherited_vlan_row(
    made: Mapping[str, Json], *, stored: Mapping[str, Json], per_edge: bool
) -> dict[str, Json]:
    """Profile VLAN row *made* given back, keeping the edge's values of *stored*."""
    row = copy_json(dict(made))
    kept = _EDGE_KEYS if per_edge else ("fixedIp", "interfaces")
    row |= {key: copy_json(stored[key]) for key in kept if key in stored}
    _flagged(row, on=False)
    return row


def _settings_of(
    label: str,
    raw: Mapping[str, Json],
    base: Mapping[str, Json],
    segments: Mapping[int, str],
) -> Read[Vlan]:
    swapped = (*_EDGE_KEYS, "override", "bindEdgeAddress")
    row = {key: value for key, value in raw.items() if key not in swapped}
    row |= {key: base[key] for key in swapped if key in base}
    for key in _FLAGGED:
        if is_dict(inner := raw.get(key)):
            row[key] = {k: v for k, v in inner.items() if k != "override"}
            if "override" in (made := as_object(base.get(key))):
                row[key] = as_object(row[key]) | {"override": made["override"]}
    found = read_vlan(row, segments)
    if isinstance(found, Unrepresentable):
        return Unrepresentable(f"{label}: {found.reason}")
    return found[1]


def _pool(label: str, raw: Mapping[str, Json], vlan: EdgeVlan) -> Read[Pool | None]:
    if raw.get("netmask") != str(vlan.address.netmask):
        shown = render_value(raw.get("netmask"))
        return Unrepresentable(
            f"{label}: netmask is {shown}, not {vlan.address.netmask}"
        )
    base, size = whole(raw.get("baseDhcpAddr")), whole(raw.get("numDhcpAddr"))
    reserved = whole(raw.get("staticReserved"))
    if base is None or size is None or reserved is None:
        return Unrepresentable(f"{label}: the DHCP pool is not three whole numbers")
    found = built(label, lambda: Pool(start=base, size=size, reserved=reserved))
    return None if found == default_pool(vlan.address.network.prefixlen) else found


def fixed_within(fixed: Iterable[FixedIp], network: IPv4Network) -> tuple[FixedIp, ...]:
    """The *fixed* IPs in *network*.

    An edge keeps the others when its VLAN is made shared, and the VCO then refuses
    every write of its device settings.
    """
    return tuple(each for each in fixed if each.address in network)


def read_own(
    label: str, raw: Mapping[str, Json], fixed: tuple[FixedIp, ...]
) -> Read[EdgeVlan]:
    """The edge's address, pool and *fixed* IPs a VLAN row holds, or why not."""
    ip, prefix = raw.get("cidrIp"), raw.get("cidrPrefix")
    if not isinstance(ip, str) or not isinstance(prefix, int | str):
        return Unrepresentable(
            f"{label}: cidrIp {render_value(ip)} with cidrPrefix"
            f" {render_value(prefix)} is no address"
        )
    address = ipv4_interface(label, ip, prefix)
    if isinstance(address, Unrepresentable):
        return address
    plain = built(label, lambda: EdgeVlan(address=address))
    if isinstance(plain, Unrepresentable):
        return plain
    pool = _pool(label, raw, plain)
    if isinstance(pool, Unrepresentable):
        return pool
    return built(
        label,
        lambda: EdgeVlan(
            address=address, pool=pool, fixed=fixed_within(fixed, address.network)
        ),
    )


class _FixedWire(TypedDict):
    macAddress: str
    lanIp: str
    description: NotRequired[str]


def _fixed_ip(label: str, stored: Json) -> Read[FixedIp]:
    if not is_dict(stored):
        return Unrepresentable(f"{label}: {render_value(stored)} is not a fixed IP")
    row = typed(label, stored, _FixedWire)
    if isinstance(row, Unrepresentable):
        return row
    if problem := unknown_key(label, stored, _FixedWire.__annotations__):
        return problem
    return built(
        label,
        lambda: FixedIp.model_validate(
            {
                "mac": row["macAddress"],
                "address": row["lanIp"],
                "description": row.get("description", ""),
            }
        ),
    )


def fixed_ips(label: str, raw: Mapping[str, Json]) -> Read[tuple[FixedIp, ...]]:
    """The fixed IPs an edge's VLAN row stores; null or absent reads as none."""
    stored = listed(label, "fixedIp", raw.get("fixedIp"))
    if isinstance(stored, Unrepresentable):
        return stored
    return read_each(
        enumerate(stored),
        lambda item: _fixed_ip(f"{label} fixedIp[{item[0]}]", item[1]),
    )


class WholeVlan(TypedDict):
    """The fields of a taken-over or local VLAN that a whole row states."""

    segment: SegmentName
    dhcp: Dhcp
    ping_response: bool
    dns_proxy: bool
    advertise: bool
    address: IPv4Interface
    pool: Pool | None
    fixed: tuple[FixedIp, ...]


def read_whole(
    label: str,
    raw: Mapping[str, Json],
    base: Mapping[str, Json],
    segments: Mapping[int, str],
) -> Read[WholeVlan]:
    """The fields of a whole VLAN row over *base*: its settings and the edge's own."""
    settings = _settings_of(label, raw, base, segments)
    if isinstance(settings, Unrepresentable):
        return settings
    # Under relay or off the VCO keeps fixed IPs that no DHCP server hands out.
    fixed = fixed_ips(label, raw) if isinstance(settings.dhcp, DhcpServer) else ()
    if isinstance(fixed, Unrepresentable):
        return fixed
    own = read_own(label, raw, fixed)
    if isinstance(own, Unrepresentable):
        return own
    return WholeVlan(
        segment=settings.segment,
        dhcp=settings.dhcp,
        ping_response=settings.ping_response,
        dns_proxy=settings.dns_proxy,
        advertise=settings.advertise,
        address=own.address,
        pool=own.pool,
        fixed=own.fixed,
    )


def unchanged(
    label: str, raw: Mapping[str, Json], expected: dict[str, Json]
) -> Unrepresentable | None:
    """Why stored *raw* is not the row a write of its read value makes, if it is not.

    A row with `override` true and a child flag false is still an override.
    """
    as_stored = meanings(raw, VLAN_ROW)
    for key in _FLAGGED:
        if is_dict(inner := as_stored.get(key)) and inner.get("override") is False:
            inner["override"] = True
    if "interfaces" not in raw:
        expected.pop("interfaces", None)
    return override_change(label, as_stored, expected, VLAN_ROW, ignored={_SAVE_MARKER})
