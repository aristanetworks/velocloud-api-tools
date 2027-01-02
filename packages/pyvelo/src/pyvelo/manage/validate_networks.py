"""Checks that no two VLANs are in overlapping networks of one segment.

The VCO refuses such a profile, and such an edge. It takes a profile whose VLAN overlaps
an edge's own, then refuses every write of that edge's settings.
"""

from collections.abc import Collection, Iterable, Iterator
from ipaddress import IPv4Network
from typing import NamedTuple

from pyvelo.manage.flatten import FieldPath, render_path
from pyvelo.manage.load import Documents
from pyvelo.manage.model import Edge, Profile, ResourceKey
from pyvelo.manage.model.edge_vlans import LocalVlan, VlanOverride
from pyvelo.manage.model.vlan import (
    VLANS_FIELD,
    Shared,
    local_vlan_label,
    vlan_label,
)
from pyvelo.manage.problems import Problem


class _Network(NamedTuple):
    """The network of one VLAN, and where a file states it."""

    label: str
    segment: str
    network: IPv4Network
    at: FieldPath
    is_own: bool
    """Whether the edge's file states it, not its profile's."""

    @property
    def shown(self) -> str:
        """The VLAN and its network, as a message names them."""
        return f"{self.label} in {self.network}"


def _shared_networks(profile: Profile) -> dict[int, _Network]:
    return {
        vlan_id: _Network(
            vlan_label(vlan_id, vlan.name),
            vlan.segment,
            vlan.addressing.address.network,
            (*VLANS_FIELD, str(vlan_id), "addressing", "address"),
            is_own=False,
        )
        for vlan_id, vlan in profile.vlans.items()
        if isinstance(vlan.addressing, Shared)
    }


def _own_networks(edge: Edge, profile: Profile) -> dict[int, _Network]:
    """The networks *edge* states, but for a VLAN that nothing defines."""
    found: dict[int, _Network] = {}
    for path, vlans in edge.vlan_maps:
        for vlan_id, own in vlans.items():
            is_local = isinstance(own, LocalVlan)
            if (vlan := own if is_local else profile.vlans.get(vlan_id)) is None:
                continue
            label = local_vlan_label if is_local else vlan_label
            found[vlan_id] = _Network(
                label(vlan_id, vlan.name),
                own.segment if isinstance(own, VlanOverride) else vlan.segment,
                own.address.network,
                (*path, str(vlan_id), "address"),
                is_own=True,
            )
    return found


def _overlaps(networks: Iterable[_Network]) -> Iterator[tuple[_Network, _Network]]:
    """Each network inside others of its segment, after the widest of them only."""
    widest: _Network | None = None
    for one in sorted(networks, key=lambda n: (n.segment, n.network)):
        if (
            widest is not None
            and one.segment == widest.segment
            and one.network.subnet_of(widest.network)
        ):
            yield widest, one
        else:
            widest = one


def reuses_a_network(
    edge: Edge, stored: Edge, profile: Profile, removed: Collection[int]
) -> bool:
    """Whether *edge* has a network that the edge as *stored* has on a *removed* VLAN.

    *profile* still has the removed VLANs, and the edge keeps them until it is written.
    """
    had = _shared_networks(profile) | _own_networks(stored, profile)
    has = _own_networks(edge, profile)
    going = [network for vlan_id, network in had.items() if vlan_id in removed]
    return any(
        one.segment == two.segment and one.network.overlaps(two.network)
        for vlan_id, one in has.items()
        if vlan_id not in removed
        for two in going
    )


def network_problems(documents: Documents) -> Iterator[Problem]:
    """Each VLAN of a profile or an edge that is inside the widest network around it."""
    why = "which the VCO refuses; use networks that do not overlap"
    shared = {
        name: _shared_networks(profile) for name, profile in documents.profiles.items()
    }
    for name, networks in shared.items():
        for outer, inner in _overlaps(networks.values()):
            yield Problem(
                documents.files.get(ResourceKey("Profile", name)),
                render_path(inner.at),
                f"{inner.shown} overlaps {outer.shown}, {why}",
            )
    for name, edge in documents.edges.items():
        if (profile := documents.profiles.get(edge.profile)) is None:
            continue
        networks = shared[edge.profile] | _own_networks(edge, profile)
        for outer, inner in _overlaps(networks.values()):
            stated, other = (inner, outer) if inner.is_own else (outer, inner)
            if stated.is_own:
                yield Problem(
                    documents.files.get(ResourceKey("Edge", name)),
                    render_path(stated.at),
                    f"{stated.shown} overlaps {other.shown}, {why}",
                )
