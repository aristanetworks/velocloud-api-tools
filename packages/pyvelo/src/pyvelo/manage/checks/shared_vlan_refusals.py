"""What an edge has on a per-edge VLAN that keeps the VLAN from becoming shared.

The VCO puts the shared address on each edge row that inherits the VLAN. It leaves the
row's fixed IPs, and the whole of a row that takes the VLAN over.
"""

from collections.abc import Iterator, Mapping
from ipaddress import IPv4Interface, IPv4Network
from typing import NamedTuple

from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.edge_vlans_get import fixed_within
from pyvelo.manage.bindings.helpers import as_object
from pyvelo.manage.bindings.vlan_override_rows import fixed_ips
from pyvelo.manage.bindings.vlans_get import networks, vlan_id_of, vlan_names
from pyvelo.manage.checks.after_run import ProfileAfter
from pyvelo.manage.checks.proposed_run import ProposedRun
from pyvelo.manage.flatten import render_path
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.problems import Problem
from pyvelo.manage.snapshot import ProfileWire, vco_name


class _MadeShared(NamedTuple):
    name: str
    network: IPv4Network
    serves: bool
    """Whether the edge's DHCP server is on, and so hands out fixed IPs."""
    renamed: bool
    """Whether another VLAN had the VLAN ID before the run."""


def _made_shared(wire: ProfileWire, profile: ProfileAfter) -> dict[int, _MadeShared]:
    """The VLANs shared after the run, by the VLAN ID of one that was per edge."""
    per_edge = {
        vlan_id_of(row) for row in networks(wire) if row.get("bindEdgeAddress") is False
    }
    had = vlan_names(wire)
    found: dict[int, _MadeShared] = {}
    for name, vlan_id in (profile.vlans() or {}).items():
        address = as_object(profile.after.get(("vlans", name, "addressing"))).get(
            "address"
        )
        if vlan_id in per_edge and isinstance(address, str):
            dhcp = as_object(profile.after.get(("vlans", name, "dhcp")))
            network = IPv4Interface(address).network
            found[vlan_id] = _MadeShared(
                name,
                network,
                serves=dhcp.get("mode") == "server",
                renamed=name not in had[vlan_id],
            )
    return found


def _why(edge: str, row: Mapping[str, Json], vlan: _MadeShared) -> str | None:
    if row.get("override") is True:
        # A take-over of a VLAN ID that passes to another VLAN is refused on its own.
        if vlan.renamed:
            return None
        return f"edge {edge} takes it over; give it back on the edge in a run before"
    fixed = fixed_ips("edge row", row)
    if not vlan.serves or isinstance(fixed, Unrepresentable):
        return None
    if not fixed_within(fixed, vlan.network):
        return None
    return f"edge {edge} has fixed IPs in {vlan.network}; remove them in a run before"


def shared_vlan_problems(run: ProposedRun) -> Iterator[Problem]:
    """Each VLAN made shared while a managed edge has what would then be unreadable."""
    for edge in run.documents.edges:
        wire = run.snapshot.edges.get(edge)
        if wire is None or wire.profile is None or run.after.moves(edge):
            continue
        profile = vco_name(wire.profile.record)
        shared = _made_shared(wire.profile, run.after.profile(profile))
        for row in networks(wire):
            vlan_id = vlan_id_of(row)
            vlan = None if vlan_id is None else shared.get(vlan_id)
            if vlan is not None and (why := _why(edge, row, vlan)) is not None:
                yield Problem(
                    run.documents.files.get(ResourceKey("Profile", profile)),
                    render_path(("vlans", vlan.name, "addressing")),
                    f"VLAN {vlan.name} cannot be made shared while {why}",
                )
