"""What an edge has that keeps a VLAN of its profile from being shared.

The VCO puts the shared address on each edge row that inherits the VLAN. It leaves the
row's fixed IPs, and the whole of a row that takes the VLAN over. It then refuses every
write of the edge's device settings while a fixed IP is outside its VLAN's network, or
two of the edge's networks overlap.
"""

from collections.abc import Iterator, Mapping
from ipaddress import IPv4Interface, IPv4Network
from typing import Final, NamedTuple

from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.vlan_override_rows import fixed_ips
from pyvelo.manage.bindings.vlans_get import networks, vlan_id_of
from pyvelo.manage.checks.proposed_run import ProposedRun
from pyvelo.manage.checks.stated_vlans import (
    EdgeOnProfile,
    StatedVlan,
    StatedVlans,
    edges_on_profiles,
)
from pyvelo.manage.flatten import Leaves, entry_of, render_path
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.edge_overrides import LOCAL_VLANS, VLAN_MAPS
from pyvelo.manage.model.vlan import (
    VLANS_FIELD,
    VlanName,
    dhcp_serves,
    vlan_label,
    vlan_names_at,
)
from pyvelo.manage.problems import Problem
from pyvelo.manage.read import held_in, observed_flat

_HIDDEN: Final = (
    "stores fixed IPs that no file shows, as the VLAN's DHCP server is off: {};"
    " remove them in the VCO first"
)


class _Network(NamedTuple):
    """The network of a VLAN on an edge."""

    vlan_id: int
    name: str | None
    segment: Json
    network: IPv4Network


def _networks(edge: Leaves, vlans: StatedVlans) -> Iterator[_Network]:
    """The network of each VLAN of *edge*, from its profile's *vlans*."""
    named = {v.vlan_id: VlanName(v.name, v.segment) for v in vlans.values()}
    named |= vlan_names_at(LOCAL_VLANS, edge)
    for path, address in edge.items():
        for at in VLAN_MAPS:
            entry = entry_of(path, at)
            if entry is not None and path == (*at, entry, "address"):
                name, segment = named.get(int(entry), (None, None))
                yield _Network(
                    int(entry),
                    name,
                    edge.get((*at, entry, "segment"), segment),
                    IPv4Interface(str(address)).network,
                )
    for vlan in vlans.values():
        if vlan.shared is not None:
            yield _Network(vlan.vlan_id, vlan.name, vlan.segment, vlan.shared)


def _fixed_ip_reason(
    row: Mapping[str, Json], was: StatedVlan, now: StatedVlan, network: IPv4Network
) -> str | None:
    fixed = fixed_ips("edge row", row)
    if isinstance(fixed, Unrepresentable):
        return None
    inside = [f.address for f in fixed if f.address in network]
    outside = [f.address for f in fixed if f.address not in network]
    # The VCO takes no fixed IP outside a network the VLAN was already shared in.
    lost = [a for a in outside if was.shared is None or a in was.shared]
    if not was.serves and ((inside and now.serves) or lost):
        return _HIDDEN.format(", ".join(map(str, (*inside, *outside))))
    if inside and now.serves:
        addresses = ", ".join(map(str, inside))
        return f"has fixed IPs there: {addresses}; remove them in a run before"
    return None


def _own_row_reason(
    run: ProposedRun,
    edge: ResourceKey,
    vlan_id: int,
    row: Mapping[str, Json],
    *,
    is_new: bool,
) -> str | None:
    """What keeps the edge's take-over or local VLAN *row* from being given back.

    `profile_vlan_problems` refuses a new profile VLAN over a local one that stays.
    """
    if vlan_id not in run.gives_up(edge):
        if is_new:
            return None
        return "takes it over; give it back on the edge in a run before"
    settings = observed_flat(run.seen.get(edge)).leaves
    fixed = fixed_ips("edge row", row)
    if isinstance(fixed, Unrepresentable) or any(
        dhcp_serves(settings.get((*at, str(vlan_id), "dhcp"))) for at in VLAN_MAPS
    ):
        return None
    return _HIDDEN.format(", ".join(str(f.address) for f in fixed)) if fixed else None


def _edge_reasons(
    run: ProposedRun, edge: EdgeOnProfile
) -> Iterator[tuple[StatedVlan, str]]:
    """Each VLAN that *edge* keeps from being shared, and what it has."""
    before = edge.before
    changed = {
        vlan_id: vlan
        for vlan_id, vlan in edge.after.items()
        if not vlan.is_renamed_at_most(before.get(vlan_id))
    }
    for row in networks(edge.wire):
        if (vlan_id := vlan_id_of(row)) is None:
            continue
        vlan, old = changed.get(vlan_id), before.get(vlan_id)
        if vlan is None or vlan.shared is None:
            continue
        if row.get("override") is True:
            why = _own_row_reason(run, edge.key, vlan_id, row, is_new=old is None)
        else:
            why = old and _fixed_ip_reason(row, old, vlan, vlan.shared)
        if why is not None:
            yield vlan, why
    own = [*_networks(run.after.settings(edge.key).leaves, edge.after)]
    for vlan in changed.values():
        for other in own:
            if (
                vlan.shared is not None
                and other.vlan_id != vlan.vlan_id
                and other.segment == vlan.segment
                and other.network.overlaps(vlan.shared)
            ):
                label = vlan_label(other.vlan_id, other.name)
                where = f"has {label} in {other.network}"
                yield vlan, f"{where}; use networks that do not overlap"


def shared_vlan_problems(run: ProposedRun) -> Iterator[Problem]:
    """Each VLAN the run would share that a managed edge keeps from being shared."""
    for edge in edges_on_profiles(run):
        if VLANS_FIELD in held_in(run.seen, edge.key):
            continue
        for vlan, why in _edge_reasons(run, edge):
            yield Problem(
                run.documents.files.get(ResourceKey("Profile", edge.profile)),
                render_path((*VLANS_FIELD, str(vlan.vlan_id), "addressing")),
                f"{vlan.label} cannot be shared in {vlan.shared} while edge"
                f" {edge.key.name} {why}",
            )
