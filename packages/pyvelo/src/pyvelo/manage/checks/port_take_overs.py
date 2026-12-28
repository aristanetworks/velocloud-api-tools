"""The profile ports that an edge's file takes over in a way that cannot be written."""

from collections.abc import Iterator

from pyvelo.manage.bindings.switched_rows import override_refusal
from pyvelo.manage.checks.profile_vlan_refusals import edges_on_their_profile
from pyvelo.manage.flatten import render_path
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.problems import Problem
from pyvelo.manage.snapshot import Snapshot


def port_take_over_problems(
    documents: Documents, snapshot: Snapshot
) -> Iterator[Problem]:
    """Each port override that cannot be written over the profile's port."""
    for name, edge, wire in edges_on_their_profile(documents, snapshot):
        file = documents.files.get(ResourceKey("Edge", name))
        for port, mode in edge.port_overrides.items():
            if reason := override_refusal(wire, edge.model, port, mode):
                at = render_path(("overrides", "interfaces", port))
                yield Problem(file, at, f"port {port}: {reason}")
