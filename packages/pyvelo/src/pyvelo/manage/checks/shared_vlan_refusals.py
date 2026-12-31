"""What an edge has that keeps a VLAN of its profile from being shared.

The VCO puts the shared address on each edge row that inherits the VLAN. It leaves the
row's fixed IPs, and the whole of a row that takes the VLAN over. It then refuses every
write of the edge's device settings while a fixed IP is outside its VLAN's network, or
two of the edge's networks overlap.
"""

from collections.abc import Iterator, Mapping
from ipaddress import IPv4Interface, IPv4Network
from typing import NamedTuple

from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.helpers import as_object
from pyvelo.manage.bindings.vlan_override_rows import fixed_ips
from pyvelo.manage.bindings.vlans_get import networks, vlan_id_of
from pyvelo.manage.checks.proposed_run import ProposedRun
from pyvelo.manage.flatten import Leaves, entry_of, render_path
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.edge_overrides import LOCAL_VLANS, VLAN_OVERRIDES
from pyvelo.manage.model.vlan import VLANS_FIELD
from pyvelo.manage.problems import Problem
from pyvelo.manage.read import held_in
from pyvelo.manage.snapshot import vco_name


class _Vlan(NamedTuple):
    """A profile VLAN as its settings state it."""

    name: str
    segment: Json
    shared: IPv4Network | None
    """The network every edge has on it; None for a VLAN addressed per edge."""
    serves: bool
    """Whether its DHCP server is on, without which no file shows its fixed IPs."""


def _vlans(profile: Leaves) -> dict[Json, _Vlan]:
    """The VLANs of *profile* by VLAN ID."""
    found: dict[Json, _Vlan] = {}
    for path, vlan_id in profile.items():
        match path:
            case ("vlans", name, "vlan_id"):
                at = path[:-1]
                address = as_object(profile.get((*at, "addressing"))).get("address")
                shared = IPv4Interface(address) if isinstance(address, str) else None
                dhcp = as_object(profile.get((*at, "dhcp")))
                found[vlan_id] = _Vlan(
                    name,
                    profile.get((*at, "segment")),
                    None if shared is None else shared.network,
                    dhcp.get("mode") == "server",
                )
            case _:
                pass
    return found


def _networks(
    edge: Leaves, vlans: Mapping[Json, _Vlan]
) -> Iterator[tuple[str, Json, IPv4Network]]:
    """Each VLAN of *edge* with its segment and network, from its profile's *vlans*."""
    segments = {vlan.name: vlan.segment for vlan in vlans.values()}
    for path, address in edge.items():
        for at in (VLANS_FIELD, VLAN_OVERRIDES, LOCAL_VLANS):
            name = entry_of(path, at)
            if name is not None and path == (*at, name, "address"):
                segment = edge.get((*at, name, "segment"), segments.get(name))
                yield name, segment, IPv4Interface(str(address)).network
    for vlan in vlans.values():
        if vlan.shared is not None:
            yield vlan.name, vlan.segment, vlan.shared


def _fixed_ip_reason(
    row: Mapping[str, Json], was: _Vlan, now: _Vlan, network: IPv4Network
) -> str | None:
    fixed = fixed_ips("edge row", row)
    if isinstance(fixed, Unrepresentable):
        return None
    inside = [str(f.address) for f in fixed if f.address in network]
    outside = [str(f.address) for f in fixed if f.address not in network]
    if not was.serves and ((inside and now.serves) or (outside and was.shared is None)):
        return (
            "stores fixed IPs that no file shows, as the VLAN's DHCP server is off:"
            f" {', '.join((*inside, *outside))}; remove them in the VCO first"
        )
    if inside and now.serves:
        return f"has fixed IPs there: {', '.join(inside)}; remove them in a run before"
    return None


def _edge_reasons(
    run: ProposedRun, edge: ResourceKey, now: Mapping[Json, _Vlan], was: Leaves
) -> Iterator[tuple[_Vlan, str]]:
    """Each VLAN of *now* that *edge* keeps from being shared, and what it has."""
    before = _vlans(was)
    changed = {i: vlan for i, vlan in now.items() if vlan != before.get(i)}
    names = {vlan.name for vlan in before.values()}
    for row in networks(run.snapshot.edges[edge.name]):
        vlan_id = vlan_id_of(row)
        vlan, old = changed.get(vlan_id), before.get(vlan_id)
        if vlan is None or vlan.shared is None or old is None:
            continue
        if row.get("override") is not True:
            if (why := _fixed_ip_reason(row, old, vlan, vlan.shared)) is not None:
                yield vlan, why
        # The check of VLAN IDs refuses a take-over whose ID passes to another VLAN.
        elif vlan.name == old.name or vlan.name not in names:
            yield vlan, "takes it over; give it back on the edge in a run before"
    own = [*_networks(run.after.settings(edge).leaves, now)]
    for vlan in changed.values():
        for name, segment, network in own:
            if (
                vlan.shared is not None
                and (name, segment) != (vlan.name, vlan.segment)
                and segment == vlan.segment
                and network.overlaps(vlan.shared)
            ):
                yield (
                    vlan,
                    f"has VLAN {name} in {network}; use networks that do not overlap",
                )


def shared_vlan_problems(run: ProposedRun) -> Iterator[Problem]:
    """Each VLAN the run would share that a managed edge keeps from being shared."""
    vlans: dict[str, dict[Json, _Vlan]] = {}
    for name, edge in run.documents.edges.items():
        key, wire = ResourceKey("Edge", name), run.snapshot.edges.get(name)
        if wire is None or wire.profile is None:
            continue
        if VLANS_FIELD in held_in(run.seen, key):
            continue
        stays_on = vco_name(wire.profile.record)
        profile = edge.profile if run.after.moves(name) else stays_on
        if profile not in vlans:
            vlans[profile] = _vlans(run.after.profile(profile).after)
        was = run.after.profile(stays_on).before
        for vlan, why in _edge_reasons(run, key, vlans[profile], was):
            yield Problem(
                run.documents.files.get(ResourceKey("Profile", profile)),
                render_path(("vlans", vlan.name, "addressing")),
                f"VLAN {vlan.name} cannot be shared in {vlan.shared} while edge"
                f" {name} {why}",
            )
