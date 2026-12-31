"""Profile VLAN changes that would harm a managed edge's own VLANs and ports.

override row = an edge VLAN row with `override` true: a take-over of a profile VLAN,
    or a local VLAN when the profile has no row with its VLAN ID.
own port = an edge's switched port row, which names the VLANs it carries by VLAN ID.
"""

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import NamedTuple, Self

from pyvelo.core.json import Json, whole
from pyvelo.manage.bindings.helpers import as_list, module_data, segment_ids
from pyvelo.manage.bindings.switched_rows import edge_switched_rows
from pyvelo.manage.bindings.vlans_get import override_networks, vlan_id_of
from pyvelo.manage.checks.after_run import AfterRun, ProfileAfter, vlan_names_at
from pyvelo.manage.flatten import FieldPath, entry_of, render_path
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.edge_overrides import LOCAL_VLANS
from pyvelo.manage.model.vlan import VlanName, name_key, vlan_label
from pyvelo.manage.problems import Problem
from pyvelo.manage.snapshot import EdgeWire, Snapshot, vco_name

type _Rows = Mapping[int, Mapping[str, Json]]


def profile_vlan_problems(
    documents: Documents, snapshot: Snapshot, after: AfterRun
) -> Iterator[Problem]:
    """Each profile VLAN removed, added or named against a managed edge's settings.

    An edge whose move to another profile is held counts for the one it stays on.
    """
    changes = {
        name: change
        for name in documents.profiles
        if (
            change := _VlanChange.of(
                documents.files.get(ResourceKey("Profile", name)), after.profile(name)
            )
        )
    }
    for name in documents.edges:
        wire = snapshot.edges.get(name)
        if wire is None or wire.profile is None or after.moves(name):
            continue
        if (change := changes.get(vco_name(wire.profile.record))) is None:
            continue
        overrides = {
            vlan_id: row
            for row in override_networks(wire)
            if (vlan_id := vlan_id_of(row)) is not None
        }
        yield from _removed(change, name, wire, overrides)
        yield from _added(change, name, overrides)
        local = {n: row for n, row in overrides.items() if n not in change.had}
        named = _local_names(local, segment_ids(wire.profile), after, name)
        yield from _named(change, name, named)


@dataclass(frozen=True)
class _VlanChange:
    """A profile's VLANs before and after a run that writes them."""

    file: PurePosixPath | None
    had: Mapping[int, VlanName]
    has: Mapping[int, VlanName]

    @classmethod
    def of(cls, file: PurePosixPath | None, profile: ProfileAfter) -> Self | None:
        """The change of *profile*'s VLANs; None if the run leaves them as stored."""
        has = profile.vlans()
        return None if has is None else cls(file, profile.stored_vlans(), has)

    def problem(self, vlan_id: int, message: str, *field: str) -> Problem:
        """What is wrong with the profile's VLAN *vlan_id*, or with *field* of it."""
        at: FieldPath = ("vlans", str(vlan_id), *field)
        return Problem(self.file, render_path(at), message)


class _OwnPort(NamedTuple):
    name: str
    ids: frozenset[int]


def _own_ports(wire: EdgeWire) -> Iterator[_OwnPort]:
    for row in edge_switched_rows(module_data(wire, "deviceSettings")):
        if isinstance(name := row.get("name"), str):
            carried = (*as_list(row.get("vlanIds")), row.get("untaggedVlan"))
            ids = (whole(vlan_id) for vlan_id in carried)
            yield _OwnPort(name, frozenset(n for n in ids if n is not None))


def _removed(
    change: _VlanChange, edge: str, wire: EdgeWire, overrides: _Rows
) -> Iterator[Problem]:
    removed = change.had.keys() - change.has.keys()

    def refused(vlan_id: int, why: str) -> Problem:
        label = vlan_label(vlan_id, change.had[vlan_id].name)
        return change.problem(vlan_id, f"removing {label} is refused while {why}")

    taken_over = removed & overrides.keys()
    for vlan_id in sorted(taken_over):
        yield refused(
            vlan_id,
            f"edge {edge} takes it over in the VCO, which would keep it as a local"
            " VLAN of the edge; give it back on the edge first",
        )
    for port, ids in _own_ports(wire):
        # The VCO accepts the change for a port whose VLAN the edge also takes over.
        for vlan_id in sorted((ids & removed) - taken_over):
            yield refused(
                vlan_id,
                f"port {port} of edge {edge} carries it in the VCO, which refuses the"
                f" change; take it off {port} on the edge first",
            )


def _added(change: _VlanChange, edge: str, overrides: _Rows) -> Iterator[Problem]:
    added = change.has.keys() - change.had.keys()
    for vlan_id in sorted(added & overrides.keys()):
        stored = overrides[vlan_id].get("name")
        local = vlan_label(vlan_id, stored if isinstance(stored, str) else None)
        yield change.problem(
            vlan_id,
            f"adding {vlan_label(vlan_id, change.has[vlan_id].name)} is refused while"
            f" edge {edge} has local {local} with the same VLAN ID in the VCO, which"
            " would turn the local VLAN into a take-over of the profile's; remove it"
            " from the edge first",
        )


def _named(
    change: _VlanChange, edge: str, local: Mapping[int, VlanName]
) -> Iterator[Problem]:
    """Each name the run gives a VLAN of the profile that one of *local* has."""
    had = {vlan_id: name_key(vlan) for vlan_id, vlan in change.had.items()}
    taken = {
        name_key(vlan): vlan_label(vlan_id, vlan.name)
        for vlan_id, vlan in local.items()
        if vlan_id not in change.has
    }
    for vlan_id, vlan in sorted(change.has.items()):
        key = name_key(vlan)
        if key != had.get(vlan_id) and key in taken:
            yield change.problem(
                vlan_id,
                f"the name {vlan.name} is refused while edge {edge} has local"
                f" {taken[key]}, because the VCO would then refuse every write of the"
                " edge's settings; give the local VLAN another name in the edge's file",
                "name",
            )


def _local_names(
    stored: _Rows, segments: Mapping[int, str], after: AfterRun, edge: str
) -> dict[int, VlanName]:
    """The edge's local VLANs after the run: *stored*, with what the run writes."""
    key = ResourceKey("Edge", edge)
    written = {entry_of(change.path, LOCAL_VLANS) for change in after.changes(key)}
    found: dict[int, VlanName] = {}
    for vlan_id, row in stored.items():
        name, segment_id = row.get("name"), whole(row.get("segmentId"))
        segment = None if segment_id is None else segments.get(segment_id)
        if str(vlan_id) in written or segment is None:
            continue
        if isinstance(name, str):
            found[vlan_id] = VlanName(name, segment)
    stated = vlan_names_at(LOCAL_VLANS, after.settings(key).leaves)
    return found | {n: vlan for n, vlan in stated.items() if str(n) in written}
