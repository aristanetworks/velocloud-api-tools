"""The profile ports that an edge's file takes over in a way that cannot be written."""

from collections.abc import Collection, Iterator

from pyvelo.manage.bindings.switched_rows import override_refusal
from pyvelo.manage.checks.after_run import ports_overridden
from pyvelo.manage.checks.profile_vlan_refusals import (
    ManagedEdge,
    edges_on_their_profile,
)
from pyvelo.manage.checks.proposed_run import ProposedRun
from pyvelo.manage.flatten import entry_of, render_path
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.problems import Problem
from pyvelo.manage.snapshot import EdgeWire


def _new_edges(run: ProposedRun) -> Iterator[ManagedEdge]:
    """Each edge the run creates on a profile that the VCO has."""
    for name, edge in run.documents.edges.items():
        profile = run.snapshot.profiles.get(edge.profile)
        if name not in run.snapshot.edges and profile is not None:
            yield ManagedEdge(name, edge, EdgeWire({}, {}, profile))


def port_take_over_problems(run: ProposedRun) -> Iterator[Problem]:
    """Each port override the run writes that cannot go over the profile's port.

    A port that the run changes in the profile of a new edge is left to its write.
    """
    for on in edges_on_their_profile(run.documents, run.snapshot):
        changes = run.after.changes(ResourceKey("Edge", on.name))
        written = ports_overridden(change.path for change in changes)
        yield from _problems(run, on, written.keys())
    for new in _new_edges(run):
        ports = ("models", new.edge.model, "interfaces")
        changes = run.after.changes(ResourceKey("Profile", new.edge.profile))
        changed = {entry_of(change.path, ports) for change in changes}
        stated = {port for _, taken in new.edge.port_maps for port in taken}
        yield from _problems(run, new, stated - changed)


def _problems(
    run: ProposedRun, on: ManagedEdge, written: Collection[str]
) -> Iterator[Problem]:
    file = run.documents.files.get(ResourceKey("Edge", on.name))
    for path, ports in on.edge.port_maps:
        for port, mode in ports.items():
            if port not in written:
                continue
            if reason := override_refusal(on.wire, on.edge.model, port, mode):
                at = render_path((*path, port))
                yield Problem(file, at, f"port {port}: {reason}")
