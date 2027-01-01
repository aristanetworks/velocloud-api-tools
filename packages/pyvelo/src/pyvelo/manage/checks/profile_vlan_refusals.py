"""An edge's local VLANs and ports that clash with its profile's VLANs in a run.

override row = an edge VLAN row with `override` true: a take-over of a profile VLAN,
    or a local VLAN when the profile has no row with its VLAN ID.
own port = an edge's switched port row, which names the VLANs it carries by VLAN ID.
"""

from collections.abc import Collection, Iterator, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from functools import cached_property
from pathlib import PurePosixPath
from typing import Final, NamedTuple, Self

from pyvelo.core.json import Json, whole
from pyvelo.manage.bindings.edge_vlan_overrides_get import reads_as_local
from pyvelo.manage.bindings.helpers import module_data, segment_ids
from pyvelo.manage.bindings.switched_rows import edge_switched_rows, vlans_in_row
from pyvelo.manage.bindings.vlans_get import override_networks, row_name, vlan_id_of
from pyvelo.manage.checks.after_run import AfterRun
from pyvelo.manage.checks.proposed_run import ProposedRun
from pyvelo.manage.compare import vlans_changed
from pyvelo.manage.flatten import FieldPath, render_path
from pyvelo.manage.local_vlan_waits import by_name, local_vlans_waiting
from pyvelo.manage.model import Profile, ResourceKey
from pyvelo.manage.model.edge_overrides import LOCAL_VLANS
from pyvelo.manage.model.vlan import (
    VLANS_FIELD,
    NameKey,
    VlanName,
    local_vlan_label,
    name_key,
    same_vlan,
    vlan_label,
    vlan_names_at,
)
from pyvelo.manage.problems import Problem
from pyvelo.manage.snapshot import EdgeWire, vco_name

type _Rows = Mapping[int, dict[str, Json]]

_FREE_THE_NAME: Final = "roll the edge back or rename the local VLAN in the VCO first"


def profile_vlan_problems(run: ProposedRun) -> Iterator[Problem]:
    """Each VLAN of a profile that clashes with a local VLAN or port of an edge.

    An edge that moves to another profile has no local VLANs: such a move is refused.
    One whose move is held counts for the profile it stays on.
    """
    profiles = {
        name: _ProfileVlans.of(run, profile)
        for name, profile in run.documents.profiles.items()
    }
    for name, edge in run.documents.edges.items():
        wire = run.snapshot.edges.get(name)
        if wire is None:
            if (profile := profiles.get(edge.profile)) is None:
                continue
            kept = run.kept_vlans(edge.profile)
            waiting = {n for n, _ in local_vlans_waiting(edge, kept, by_name(kept))}
            local = _local_vlans(run.after, name, {}, {}, waiting=waiting)
            yield from _clashes(run, profile, name, local)
            yield from _not_yet_gone(run, profile, name, local)
            continue
        if wire.profile is None or run.after.moves(name):
            continue
        if (profile := profiles.get(vco_name(wire.profile.record))) is None:
            continue
        overrides = _overrides(wire)
        key = ResourceKey("Edge", name)
        given_up = run.gives_up(key)
        yield from _taken_over(profile, name, wire, overrides, given_up)
        if not run.clears_its_ports(key):
            yield from _on_a_port(profile, name, wire, overrides)
        yield from _added(profile, name, overrides, given_up)
        stored = {n: row for n, row in overrides.items() if n not in profile.had}
        local = _local_vlans(run.after, name, stored, segment_ids(wire.profile))
        yield from _clashes(run, profile, name, local)
        yield from _not_yet_gone(run, profile, name, local, refused=overrides)
    for key in run.deleted_edges():
        yield from _deleted_too_late(run, profiles, key)


@dataclass(frozen=True)
class _ProfileVlans:
    """A profile's VLANs before and after a run; the same when it cannot write them."""

    profile: Profile
    file: PurePosixPath | None
    had: Mapping[int, VlanName]
    has: Mapping[int, VlanName]

    @classmethod
    def of(cls, run: ProposedRun, profile: Profile) -> Self:
        """The VLANs of *profile*, as the files state it, in the VCO."""
        after = run.after.profile(profile.name)
        had, has = after.stored_vlans(), after.vlans()
        file = run.documents.files.get(ResourceKey("Profile", profile.name))
        return cls(profile, file, had, had if has is None else has)

    @cached_property
    def by_name(self) -> Mapping[NameKey, int]:
        """The VLAN ID after the run by name."""
        return {name_key(vlan): vlan_id for vlan_id, vlan in self.has.items()}

    @cached_property
    def removed(self) -> AbstractSet[int]:
        """The VLANs that the run removes."""
        return self.had.keys() - self.has.keys()

    @cached_property
    def _gone(self) -> Mapping[int, VlanName]:
        return {n: vlan for n, vlan in self.had.items() if n in self.removed}

    def gone_for(self, vlan_id: int, vlan: VlanName) -> int | None:
        """The VLAN with that ID or name that the run removes from the profile."""
        return same_vlan(vlan_id, vlan, self._gone)

    def way_out(self, vlan_id: int, edge: str) -> str:
        """How to free *edge* of a clash with VLAN *vlan_id*, as the VCO has it."""
        stated = self.profile.vlans.get(vlan_id)
        theirs = vlan_label(vlan_id, self.has[vlan_id].name)
        if stated is None:
            return (
                f"take edge {edge}'s changes out of the files and roll {theirs} back"
                " first"
            )
        if name_key(stated) == name_key(self.has[vlan_id]):
            return _FREE_THE_NAME
        return f"settle {theirs} of the profile with adopt or rollback first"

    def gets_its_name(self, vlan_id: int) -> bool:
        """Whether the run gives VLAN *vlan_id* the name it has afterwards."""
        had = self.had.get(vlan_id)
        return had is None or name_key(had) != name_key(self.has[vlan_id])

    def not_removed(self, vlan_id: int, why: str) -> Problem:
        """That the run cannot remove VLAN *vlan_id* while *why*."""
        label = vlan_label(vlan_id, self.had[vlan_id].name)
        return self.problem(vlan_id, f"removing {label} is refused while {why}")

    def problem(self, vlan_id: int, message: str, *field: str) -> Problem:
        """What is wrong with the profile's VLAN *vlan_id*, or with *field* of it."""
        at: FieldPath = (*VLANS_FIELD, str(vlan_id), *field)
        return Problem(self.file, render_path(at), message)


def _overrides(wire: EdgeWire) -> _Rows:
    """The override rows of an edge by VLAN ID."""
    return {
        vlan_id: row
        for row in override_networks(wire)
        if (vlan_id := vlan_id_of(row)) is not None
    }


class _OwnPort(NamedTuple):
    name: str
    ids: frozenset[int]
    disabled: bool

    def on(self, edge: str) -> str:
        """The port as text names it."""
        return f"port {self.name} of edge {edge}"

    @property
    def way_out(self) -> str:
        """What to do on the edge first so that the port carries no removed VLAN."""
        return f"give {self.name} back" if self.disabled else f"take it off {self.name}"


def _own_ports(wire: EdgeWire) -> Iterator[_OwnPort]:
    for row in edge_switched_rows(module_data(wire, "deviceSettings")):
        if isinstance(name := row.get("name"), str):
            yield _OwnPort(
                name, vlans_in_row(row), disabled=row.get("disabled") is True
            )


def _taken_over(
    profile: _ProfileVlans,
    edge: str,
    wire: EdgeWire,
    overrides: _Rows,
    given_up: Collection[int],
) -> Iterator[Problem]:
    """Each removed VLAN that the edge takes over, but for those *given_up*."""
    segments = {} if wire.profile is None else segment_ids(wire.profile)
    taken_over = profile.removed & overrides.keys()
    for vlan_id in sorted(taken_over):
        name = profile.had[vlan_id].name
        if vlan_id in given_up and reads_as_local(
            overrides[vlan_id], name, vlan_id, segments
        ):
            continue
        yield profile.not_removed(
            vlan_id,
            f"edge {edge} takes it over in the VCO, which would keep it as a local"
            " VLAN of the edge; give it back on the edge first",
        )


def _on_a_port(
    profile: _ProfileVlans, edge: str, wire: EdgeWire, overrides: _Rows
) -> Iterator[Problem]:
    """Each removed VLAN that an own port of the edge carries in the VCO."""
    for port, vlan_id in _carried(profile, wire, overrides):
        yield profile.not_removed(
            vlan_id,
            f"{port.on(edge)} carries it in the VCO, which refuses the change;"
            f" {port.way_out} on the edge first",
        )


def _carried(
    profile: _ProfileVlans, wire: EdgeWire, overrides: Collection[int]
) -> Iterator[tuple[_OwnPort, int]]:
    """Each own port with a removed VLAN, for which the VCO refuses the removal.

    It accepts it for a port whose VLAN the edge also takes over.
    """
    for port in _own_ports(wire):
        for vlan_id in sorted((port.ids & profile.removed).difference(overrides)):
            yield port, vlan_id


def _deleted_too_late(
    run: ProposedRun, profiles: Mapping[str, _ProfileVlans], edge: ResourceKey
) -> Iterator[Problem]:
    """Each removed VLAN on a port of *edge*, which the run deletes only after that."""
    wire = run.snapshot.edges.get(edge.name)
    if wire is None or wire.profile is None:
        return
    profile = profiles.get(vco_name(wire.profile.record))
    if profile is None:
        return
    if run.deletes_first(edge, ResourceKey("Profile", profile.profile.name)):
        return
    users = ", ".join(key.label for key in run.users_of(edge))
    for port, vlan_id in _carried(profile, wire, _overrides(wire)):
        yield profile.not_removed(
            vlan_id,
            f"{port.on(edge.name)} carries it in the VCO, which refuses the change;"
            f" this run cannot delete the edge first, as it is used by {users}; delete"
            " it in a run before",
        )


def _added(
    profile: _ProfileVlans, edge: str, overrides: _Rows, given_up: Collection[int]
) -> Iterator[Problem]:
    added = profile.has.keys() - profile.had.keys()
    for vlan_id in sorted((added & overrides.keys()).difference(given_up)):
        local = local_vlan_label(vlan_id, row_name(overrides[vlan_id]))
        yield profile.problem(
            vlan_id,
            f"adding {vlan_label(vlan_id, profile.has[vlan_id].name)} is refused while"
            f" edge {edge} has {local} with the same VLAN ID in the VCO, which"
            " would turn the local VLAN into a take-over of the profile's; remove it"
            " from the edge first",
        )


class _LocalVlans(NamedTuple):
    names: Mapping[int, VlanName]
    """An edge's local VLANs after the run."""
    written: Collection[int]
    """Those that the run writes."""


def _local_vlans(
    after: AfterRun,
    edge: str,
    stored: _Rows,
    segments: Mapping[int, str],
    *,
    waiting: Collection[int] = (),
) -> _LocalVlans:
    """The local VLANs of *edge*: *stored*, with what the run writes, less *waiting*."""
    key = ResourceKey("Edge", edge)
    written = vlans_changed(after.changes(key), LOCAL_VLANS)
    if not stored and not written:
        return _LocalVlans({}, written)
    found: dict[int, VlanName] = {}
    for vlan_id, row in stored.items():
        segment_id = whole(row.get("segmentId"))
        segment = None if segment_id is None else segments.get(segment_id)
        if vlan_id in written or segment is None:
            continue
        if (name := row_name(row)) is not None:
            found[vlan_id] = VlanName(name, segment)
    after_run = vlan_names_at(LOCAL_VLANS, after.settings(key).leaves)
    found |= {n: vlan for n, vlan in after_run.items() if n in written - {*waiting}}
    return _LocalVlans(found, written)


def _at_the_edge(
    run: ProposedRun, edge: ResourceKey, vlan_id: int, message: str
) -> Problem:
    at = render_path((*LOCAL_VLANS, str(vlan_id)))
    return Problem(run.documents.files.get(edge), at, message)


def _clashes(
    run: ProposedRun, profile: _ProfileVlans, edge: str, local: _LocalVlans
) -> Iterator[Problem]:
    """Each of *local* with the ID or the name of a VLAN that *profile* then has.

    An edge that the run does not write is refused only a name that the run gives.
    """
    key = ResourceKey("Edge", edge)

    def in_the_vco(vlan_id: int, other: int, why: str) -> Problem:
        theirs = vlan_label(other, profile.has[other].name)
        message = f"profile {profile.profile.name} has {theirs} in the VCO, {why}"
        way_out = profile.way_out(other, edge)
        return _at_the_edge(run, key, vlan_id, f"{message}; {way_out}")

    for vlan_id, vlan in sorted(local.names.items()):
        label = local_vlan_label(vlan_id, vlan.name)
        if vlan_id in profile.has:
            if vlan_id in local.written:
                why = f"so the edge cannot have {label}"
                yield in_the_vco(vlan_id, vlan_id, why)
            continue
        if (other := profile.by_name.get(name_key(vlan))) is None:
            continue
        if profile.gets_its_name(other):
            yield profile.problem(
                other,
                f"the name {profile.has[other].name} is refused while edge {edge} has"
                f" {label}, because the VCO would then refuse every write of the edge's"
                f" settings; {_FREE_THE_NAME}",
                "name",
            )
        elif run.settings_write(key) is not None:
            why = (
                f"which refuses every write of the edge's settings while {label} has"
                " the same name"
            )
            yield in_the_vco(vlan_id, other, why)


def _not_yet_gone(
    run: ProposedRun,
    profile: _ProfileVlans,
    edge: str,
    local: _LocalVlans,
    *,
    refused: Collection[int] = (),
) -> Iterator[Problem]:
    """Each of *local* written while *profile* still has its ID or its name.

    The removals of the VLANs in *refused* are refused already.
    """
    key, name = ResourceKey("Edge", edge), profile.profile.name
    for vlan_id, vlan in sorted(local.names.items()):
        gone = profile.gone_for(vlan_id, vlan)
        if gone is None or gone in refused:
            continue
        if not run.writes_first(key, ResourceKey("Profile", name)):
            continue
        theirs = vlan_label(gone, profile.had[gone].name)
        yield _at_the_edge(
            run,
            key,
            vlan_id,
            f"edge {edge} cannot have {local_vlan_label(vlan_id, vlan.name)} while"
            f" profile {name} still has {theirs}: this run writes the edge first;"
            f" remove {theirs} in a run before",
        )
