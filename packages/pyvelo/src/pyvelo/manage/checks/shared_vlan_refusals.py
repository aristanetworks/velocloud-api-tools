"""What an edge has that keeps a VLAN of its profile from being shared.

The VCO puts the shared address on each edge row that inherits the VLAN. It leaves the
row's fixed IPs, and the whole of a row that takes the VLAN over. It then refuses every
write of the edge's device settings while a fixed IP is outside its VLAN's network, or
two of the edge's networks overlap.
"""

from collections.abc import Iterator, Mapping
from ipaddress import IPv4Interface, IPv4Network
from typing import NamedTuple, Self

from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.helpers import as_object
from pyvelo.manage.bindings.vlan_override_rows import fixed_ips
from pyvelo.manage.bindings.vlans_get import networks, vlan_id_of
from pyvelo.manage.checks.after_run import vlan_names_at
from pyvelo.manage.checks.proposed_run import ProposedRun
from pyvelo.manage.flatten import Leaves, entry_of, render_path
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.edge_overrides import LOCAL_VLANS, VLAN_MAPS
from pyvelo.manage.model.vlan import VLANS_FIELD, VlanName, vlan_label
from pyvelo.manage.problems import Problem
from pyvelo.manage.read import held_in
from pyvelo.manage.snapshot import vco_name


class _Vlan(NamedTuple):
    """A profile VLAN as its settings state it."""

    vlan_id: int
    name: str
    segment: str
    shared: IPv4Network | None
    """The network every edge has on it; None for a VLAN addressed per edge."""
    serves: bool
    """Whether its DHCP server is on, without which no file shows its fixed IPs."""

    @property
    def label(self) -> str:
        """The VLAN as a message names it."""
        return vlan_label(self.vlan_id, self.name)

    def is_renamed_at_most(self, before: Self | None) -> bool:
        """Whether *before* is this VLAN, apart from its name."""
        return before is not None and self == before._replace(name=self.name)


def _vlans(profile: Leaves) -> dict[int, _Vlan]:
    """The VLANs of *profile* by VLAN ID."""
    found: dict[int, _Vlan] = {}
    for vlan_id, (name, segment) in vlan_names_at(VLANS_FIELD, profile).items():
        at = (*VLANS_FIELD, str(vlan_id))
        address = as_object(profile.get((*at, "addressing"))).get("address")
        shared = IPv4Interface(address).network if isinstance(address, str) else None
        serves = as_object(profile.get((*at, "dhcp"))).get("mode") == "server"
        found[vlan_id] = _Vlan(vlan_id, name, segment, shared, serves)
    return found


class _Network(NamedTuple):
    """The network of a VLAN on an edge."""

    vlan_id: int
    name: str | None
    segment: Json
    network: IPv4Network


def _networks(edge: Leaves, vlans: Mapping[int, _Vlan]) -> Iterator[_Network]:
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
    run: ProposedRun, edge: ResourceKey, now: Mapping[int, _Vlan], was: Leaves
) -> Iterator[tuple[_Vlan, str]]:
    """Each VLAN of *now* that *edge* keeps from being shared, and what it has."""
    before = _vlans(was)
    changed = {
        vlan_id: vlan
        for vlan_id, vlan in now.items()
        if not vlan.is_renamed_at_most(before.get(vlan_id))
    }
    for row in networks(run.snapshot.edges[edge.name]):
        if (vlan_id := vlan_id_of(row)) is None:
            continue
        vlan, old = changed.get(vlan_id), before.get(vlan_id)
        if vlan is None or vlan.shared is None or old is None:
            continue
        if row.get("override") is True:
            yield vlan, "takes it over; give it back on the edge in a run before"
        elif (why := _fixed_ip_reason(row, old, vlan, vlan.shared)) is not None:
            yield vlan, why
    own = [*_networks(run.after.settings(edge).leaves, now)]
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
    vlans: dict[str, dict[int, _Vlan]] = {}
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
                render_path((*VLANS_FIELD, str(vlan.vlan_id), "addressing")),
                f"{vlan.label} cannot be shared in {vlan.shared} while edge"
                f" {name} {why}",
            )
