"""Profile VLAN changes the VCO would carry into a managed edge's override rows.

override row = an edge VLAN row with `override` true: a take-over of a profile VLAN,
    or a local VLAN when the profile has no row with its VLAN ID.
port row = an edge switched port row, which takes over a profile port and names
    the VLANs it carries by VLAN ID.
"""

from collections.abc import Iterator, Mapping
from pathlib import PurePosixPath
from typing import NamedTuple

from pyvelo.core.json import whole
from pyvelo.manage.bindings.helpers import as_list, module_data
from pyvelo.manage.bindings.switched_rows import edge_switched_rows
from pyvelo.manage.bindings.vlans_get import (
    override_networks,
    vlan_id_of,
    vlan_names,
)
from pyvelo.manage.checks.after_run import AfterRun
from pyvelo.manage.flatten import render_path
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.edge import Edge
from pyvelo.manage.problems import Problem
from pyvelo.manage.snapshot import EdgeWire, Snapshot, vco_name


class ManagedEdge(NamedTuple):
    """A managed edge's file and its wire, on the profile its file names."""

    name: str
    edge: Edge
    wire: EdgeWire


def edges_on_their_profile(
    documents: Documents, snapshot: Snapshot
) -> Iterator[ManagedEdge]:
    """Each managed edge the VCO has on the profile its file names."""
    for name, edge in documents.edges.items():
        wire = snapshot.edges.get(name)
        if wire is None or wire.profile is None:
            continue
        if vco_name(wire.profile.record) == edge.profile:
            yield ManagedEdge(name, edge, wire)


def profile_vlan_problems(
    documents: Documents, snapshot: Snapshot, after: AfterRun
) -> Iterator[Problem]:
    """Each profile VLAN removed, renumbered or added over a managed edge's row."""
    vlans_after = {name: after.profile(name).vlans() for name in documents.profiles}
    for _, edge, wire in edges_on_their_profile(documents, snapshot):
        vlans = vlans_after.get(edge.profile)
        if wire.profile is None or vlans is None:
            continue
        file = documents.files.get(ResourceKey("Profile", edge.profile))
        had = vlan_names(wire.profile)
        new = {name: number for name, number in vlans.items() if number not in had}
        kept = set(vlans.values())
        taken_over: set[int] = set()
        for row in override_networks(wire):
            vlan_id = vlan_id_of(row)
            if vlan_id is None:
                continue
            if vlan_id in had:
                if vlan_id not in kept:
                    taken_over.add(vlan_id)
                    held = _TakenOver(edge.name)
                    yield from _taken_away(file, had[vlan_id], new, vlan_id, held)
            else:
                local = row.get("name")
                named = local if isinstance(local, str) else None
                yield from _added(file, new, edge.name, named, vlan_id)
        # The VCO accepts the change for a port whose VLAN the edge also takes over.
        for port, vlan_id in _port_vlans(wire):
            if vlan_id in had and vlan_id not in kept and vlan_id not in taken_over:
                held = _Carried(edge.name, port)
                yield from _taken_away(file, had[vlan_id], new, vlan_id, held)


def _port_vlans(wire: EdgeWire) -> Iterator[tuple[str, int]]:
    for row in edge_switched_rows(module_data(wire, "deviceSettings")):
        port = row.get("name")
        named = [*as_list(row.get("vlanIds")), row.get("untaggedVlan")]
        ids = {number for value in named if (number := whole(value)) is not None}
        if isinstance(port, str):
            yield from ((port, vlan_id) for vlan_id in sorted(ids))


class _TakenOver(NamedTuple):
    edge: str

    def why(self, kept: str) -> str:
        return (
            f"edge {self.edge} takes it over in the VCO, which would keep {kept} as"
            " a local VLAN of the edge; give it back on the edge first"
        )


class _Carried(NamedTuple):
    edge: str
    port: str

    def why(self, kept: str) -> str:
        return (
            f"port {self.port} of edge {self.edge} carries {kept} in the VCO, which"
            f" refuses the change; take it off {self.port} on the edge first"
        )


def _taken_away(
    file: PurePosixPath | None,
    names: tuple[str, ...],
    new: Mapping[str, int],
    vlan_id: int,
    held: _TakenOver | _Carried,
) -> Iterator[Problem]:
    if renumbered := [name for name in names if name in new]:
        for name in renumbered:
            yield Problem(
                file,
                render_path(("vlans", name, "vlan_id")),
                f"changing the VLAN ID of VLAN {name} from {vlan_id} to {new[name]} is"
                f" refused while {held.why(f'VLAN ID {vlan_id}')}",
            )
        return
    name = ", ".join(names)
    yield Problem(
        file,
        render_path(("vlans", name)),
        f"removing VLAN {name} (VLAN ID {vlan_id}) is refused while {held.why('it')}",
    )


def _added(
    file: PurePosixPath | None,
    new: Mapping[str, int],
    edge: str,
    local: str | None,
    vlan_id: int,
) -> Iterator[Problem]:
    for name, new_id in new.items():
        if new_id == vlan_id:
            same = "VLAN ID"
            outcome = (
                "which would turn the local VLAN into a take-over of the profile's"
            )
        elif name == local:
            same = "name"
            outcome = (
                f"which would leave the edge two VLANs named {name}, which its file"
                " cannot state"
            )
        else:
            continue
        yield Problem(
            file,
            render_path(("vlans", name)),
            f"adding VLAN {name} (VLAN ID {new_id}) is refused while edge {edge} has"
            f" local VLAN {local} (VLAN ID {vlan_id}) with the same {same} in the VCO,"
            f" {outcome}; remove it from the edge first",
        )
