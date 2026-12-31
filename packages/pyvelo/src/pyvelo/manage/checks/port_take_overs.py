"""The profile ports that an edge's file takes over in a way that cannot be written."""

from collections.abc import Collection, Iterator
from typing import NamedTuple

from pyvelo.manage.bindings.override_rows import profile_row, take_over_refusal
from pyvelo.manage.bindings.switched_rows import override_refusal
from pyvelo.manage.checks.after_run import ports_overridden
from pyvelo.manage.checks.proposed_run import ProposedRun
from pyvelo.manage.flatten import entry_of, render_path
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.edge import Edge
from pyvelo.manage.model.edge_overrides import Lag, PortOverride
from pyvelo.manage.model.profile import Routed
from pyvelo.manage.problems import Problem
from pyvelo.manage.read import held_in
from pyvelo.manage.snapshot import EdgeWire, Snapshot, vco_name


class _ManagedEdge(NamedTuple):
    """A managed edge's file and its wire, on the profile its file names."""

    name: str
    edge: Edge
    wire: EdgeWire


def _edges_on_their_profile(
    documents: Documents, snapshot: Snapshot
) -> Iterator[_ManagedEdge]:
    """Each managed edge the VCO has on the profile its file names."""
    for name, edge in documents.edges.items():
        wire = snapshot.edges.get(name)
        if wire is None or wire.profile is None:
            continue
        if vco_name(wire.profile.record) == edge.profile:
            yield _ManagedEdge(name, edge, wire)


def _new_edges(run: ProposedRun) -> Iterator[_ManagedEdge]:
    """Each edge the run creates on a profile that the VCO has."""
    for name, edge in run.documents.edges.items():
        profile = run.snapshot.profiles.get(edge.profile)
        if name not in run.snapshot.edges and profile is not None:
            yield _ManagedEdge(name, edge, EdgeWire({}, {}, profile))


def _kept_refusal(
    wire: EdgeWire, family: str, port: str, mode: PortOverride | Lag
) -> str | None:
    """Why *port* cannot be taken over after a write of its row in the profile."""
    made = profile_row(wire, family, port)
    if made is None or not isinstance(mode, Routed):
        return None
    return take_over_refusal(made)


def port_take_over_problems(run: ProposedRun) -> Iterator[Problem]:
    """Each port override the run writes that cannot go over the profile's port.

    Of a port that the run also changes in the profile of a new edge, only what that
    write keeps counts.
    """
    for on in _edges_on_their_profile(run.documents, run.snapshot):
        changes = run.after.changes(ResourceKey("Edge", on.name))
        written = ports_overridden(change.path for change in changes)
        yield from _problems(run, on, written.keys())
        yield from _unread_profile(run, on)
    for new in _new_edges(run):
        ports = ("models", new.edge.model, "interfaces")
        changes = run.after.changes(ResourceKey("Profile", new.edge.profile))
        changed = {entry_of(change.path, ports) for change in changes}
        stated = {port for _, taken in new.edge.port_maps for port in taken}
        yield from _problems(run, new, stated, changed)


def _problems(
    run: ProposedRun,
    on: _ManagedEdge,
    written: Collection[str],
    changed: Collection[str | None] = (),
) -> Iterator[Problem]:
    file = run.documents.files.get(ResourceKey("Edge", on.name))
    for path, ports in on.edge.port_maps:
        for port, mode in ports.items():
            if port not in written:
                continue
            refusal = _kept_refusal if port in changed else override_refusal
            if reason := refusal(on.wire, on.edge.model, port, mode):
                at = render_path((*path, port))
                yield Problem(file, at, f"port {port}: {reason}")


def _unread_profile(run: ProposedRun, on: _ManagedEdge) -> Iterator[Problem]:
    """Why the run cannot write *on*'s ports: those of its profile cannot be read."""
    key = ResourceKey("Edge", on.name)
    reason = held_in(run.seen, ResourceKey("Profile", on.edge.profile)).get(("models",))
    if reason is not None and run.after.changes_in(key, "deviceSettings"):
        message = f"the ports of its profile cannot be read: {reason}"
        yield Problem(run.documents.files.get(key), "profile", message)
