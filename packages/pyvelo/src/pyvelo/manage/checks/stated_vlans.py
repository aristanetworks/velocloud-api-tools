"""The VLANs of each edge's profile, before and after a run, as settings state them."""

from collections.abc import Iterator, Mapping
from functools import cache
from ipaddress import IPv4Interface, IPv4Network
from typing import NamedTuple, Self

from pyvelo.manage.checks.proposed_run import ProposedRun
from pyvelo.manage.flatten import Leaves
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.vlan import (
    VLANS_FIELD,
    dhcp_serves,
    shared_address_at,
    vlan_label,
    vlan_names_at,
)
from pyvelo.manage.snapshot import EdgeWire, vco_name


class StatedVlan(NamedTuple):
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


type StatedVlans = Mapping[int, StatedVlan]


def _stated_vlans(profile: Leaves) -> dict[int, StatedVlan]:
    found: dict[int, StatedVlan] = {}
    for vlan_id, (name, segment) in vlan_names_at(VLANS_FIELD, profile).items():
        at = (*VLANS_FIELD, str(vlan_id))
        address = shared_address_at(at, profile)
        shared = None if address is None else IPv4Interface(address).network
        serves = dhcp_serves(profile.get((*at, "dhcp")))
        found[vlan_id] = StatedVlan(vlan_id, name, segment, shared, serves)
    return found


def vlans_leaving(run: ProposedRun, profile: str) -> StatedVlans:
    """The VLANs that *run* takes off *profile*, by ID."""
    around = run.after.profile(profile)
    kept = _stated_vlans(around.after)
    before = _stated_vlans(around.before)
    return {vlan_id: vlan for vlan_id, vlan in before.items() if vlan_id not in kept}


class EdgeOnProfile(NamedTuple):
    """An edge in the VCO, and the VLANs of its profile around the run."""

    key: ResourceKey
    wire: EdgeWire
    profile: str
    """The profile the edge is on after the run."""
    before: StatedVlans
    after: StatedVlans
    left: str | None
    """The profile that the run takes the edge off, if it moves the edge."""
    left_after: StatedVlans
    """The VLANs after the run of the profile the edge is on now."""


def edges_on_profiles(run: ProposedRun) -> Iterator[EdgeOnProfile]:
    """Each edge of the files that the VCO has on a profile."""

    @cache
    def before(profile: str) -> StatedVlans:
        return _stated_vlans(run.after.profile(profile).before)

    @cache
    def after(profile: str) -> StatedVlans:
        return _stated_vlans(run.after.profile(profile).after)

    for name, edge in run.documents.edges.items():
        wire = run.snapshot.edges.get(name)
        if wire is None or wire.profile is None:
            continue
        stays_on = vco_name(wire.profile.record)
        profile = edge.profile if run.after.moves(name) else stays_on
        key = ResourceKey("Edge", name)
        yield EdgeOnProfile(
            key,
            wire,
            profile,
            before(stays_on),
            after(profile),
            left=stays_on if run.after.moves(name) else None,
            left_after=after(stays_on),
        )
