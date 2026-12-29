"""Profile VLAN changes the VCO would carry into a managed edge's override rows.

override row = an edge VLAN row with `override` true: a take-over of a profile VLAN,
    or a local VLAN when the profile has no row with its VLAN ID.
port row = an edge switched port row, which takes over a profile port and names
    the VLANs it carries by VLAN ID.
"""

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from functools import cached_property
from pathlib import PurePosixPath
from typing import NamedTuple

from pyvelo.core.json import Json, whole
from pyvelo.manage.bindings.helpers import as_list, module_data
from pyvelo.manage.bindings.switched_rows import edge_switched_rows
from pyvelo.manage.bindings.vlans_get import (
    override_networks,
    vlan_id_of,
    vlan_names,
)
from pyvelo.manage.checks.after_run import AfterRun
from pyvelo.manage.flatten import Leaves, render_path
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
    """Each profile VLAN removed, renumbered or added over a managed edge's row.

    A port that the run makes an access port on another VLAN is left to that write.
    """
    vlans_after = {name: after.profile(name).vlans() for name in documents.profiles}
    for name, edge, wire in edges_on_their_profile(documents, snapshot):
        vlans = vlans_after.get(edge.profile)
        if wire.profile is None or vlans is None:
            continue
        file = documents.files.get(ResourceKey("Profile", edge.profile))
        change = _VlanChange(file, vlan_names(wire.profile), vlans)
        taken_over: set[int] = set()
        for row in override_networks(wire):
            vlan_id = vlan_id_of(row)
            if vlan_id is None:
                continue
            if vlan_id not in change.had:
                local = row.get("name")
                named = local if isinstance(local, str) else None
                yield from _added(file, change.new, edge.name, named, vlan_id)
            elif problems := change.taken_away(
                vlan_id, _TakenOver(edge.name, change.passes_to(vlan_id))
            ):
                taken_over.add(vlan_id)
                yield from problems
        leaves = after.settings(ResourceKey("Edge", name)).leaves
        for port, ids in _port_vlans(wire):
            stays = change.keeps(ids)
            # The VCO accepts the change for a port whose VLAN the edge also takes over.
            for vlan_id in sorted((ids & change.had.keys()) - taken_over):
                moves = _access_vlan(leaves, port) not in {None, *change.had[vlan_id]}
                to = None
                if not stays and not moves:
                    to = change.passes_to(vlan_id, only_if_own_stays=True)
                yield from change.taken_away(vlan_id, _Carried(edge.name, port, to))


def _access_vlan(leaves: Leaves, port: str) -> Json:
    """The VLAN of an edge's own access port after the run; None for another port."""
    path = ("overrides", "interfaces", port)
    return (
        leaves.get((*path, "vlan")) if leaves.get((*path, "mode")) == "access" else None
    )


class _TakenOver(NamedTuple):
    edge: str
    passes_to: str | None
    """The other profile VLAN that gets its VLAN ID."""

    def why(self, kept: str) -> str:
        if self.passes_to is not None:
            return (
                f"edge {self.edge} takes it over in the VCO, which would pass the"
                f" take-over to VLAN {self.passes_to}; give it back on the edge first"
            )
        return (
            f"edge {self.edge} takes it over in the VCO, which would keep {kept} as"
            " a local VLAN of the edge; give it back on the edge first"
        )


class _Carried(NamedTuple):
    edge: str
    port: str
    passes_to: str | None
    """The other profile VLAN that gets its VLAN ID."""

    def why(self, kept: str) -> str:
        if self.passes_to is not None:
            return (
                f"port {self.port} of edge {self.edge} carries {kept} in the VCO,"
                f" which would then be VLAN {self.passes_to}; take it off"
                f" {self.port} first"
            )
        return (
            f"port {self.port} of edge {self.edge} carries {kept} in the VCO, which"
            f" refuses the change; take it off {self.port} on the edge first"
        )


@dataclass(frozen=True)
class _VlanChange:
    """A profile's VLANs before and after a run."""

    file: PurePosixPath | None
    had: Mapping[int, tuple[str, ...]]
    """The names by VLAN ID before."""
    vlans: Mapping[str, int]
    """Each VLAN's ID by name after."""

    @cached_property
    def new(self) -> dict[str, int]:
        """The VLANs whose VLAN ID the profile did not have."""
        return {name: n for name, n in self.vlans.items() if n not in self.had}

    def keeps(self, ids: frozenset[int]) -> bool:
        """Whether *ids* are the same VLANs before and after."""
        before = {name for vlan_id in ids for name in self.had.get(vlan_id, ())}
        return before == {
            name for name, vlan_id in self.vlans.items() if vlan_id in ids
        }

    def passes_to(self, vlan_id: int, *, only_if_own_stays: bool = False) -> str | None:
        """The other VLAN that *vlan_id* passes to; None if it stays or is renamed.

        With *only_if_own_stays*, also None if the run removes its own VLAN.
        """
        own = self.had[vlan_id]
        now = [name for name, number in self.vlans.items() if number == vlan_id]
        if not now or not {*now}.isdisjoint(own):
            return None
        if self.vlans.keys().isdisjoint(own):
            before = {name for names in self.had.values() for name in names}
            if only_if_own_stays or before.isdisjoint(now):
                return None
        return ", ".join(now)

    def taken_away(self, vlan_id: int, held: _TakenOver | _Carried) -> list[Problem]:
        """What is wrong with *vlan_id* leaving its VLAN while *held* has it."""
        if held.passes_to is None and vlan_id in self.vlans.values():
            return []
        names = self.had[vlan_id]
        if renumbered := [name for name in names if name in self.vlans]:
            why = held.why(f"VLAN ID {vlan_id}")
            return [
                Problem(
                    self.file,
                    render_path(("vlans", name, "vlan_id")),
                    f"changing the VLAN ID of VLAN {name} from {vlan_id} to"
                    f" {self.vlans[name]} is refused while {why}",
                )
                for name in renumbered
            ]
        name = ", ".join(names)
        return [
            Problem(
                self.file,
                render_path(("vlans", name)),
                f"removing VLAN {name} (VLAN ID {vlan_id}) is refused while"
                f" {held.why('it')}",
            )
        ]


def _port_vlans(wire: EdgeWire) -> Iterator[tuple[str, frozenset[int]]]:
    for row in edge_switched_rows(module_data(wire, "deviceSettings")):
        port = row.get("name")
        named = [*as_list(row.get("vlanIds")), row.get("untaggedVlan")]
        if isinstance(port, str):
            yield port, frozenset(n for v in named if (n := whole(v)) is not None)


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
