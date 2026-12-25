"""Refusing a profile port made switched while an edge has its own subinterfaces on it.

The VCO deletes them without a word, unless the edge overrides the port.
"""

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.core.json import whole
from pyvelo.manage.bindings.helpers import module_data, named_row, rows_at
from pyvelo.manage.bindings.interfaces_put import ROUTED
from pyvelo.manage.bindings.resources_get import edge_family
from pyvelo.manage.flatten import render_path
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.own_rules import edges_on
from pyvelo.manage.plan import Plan, removed_edges
from pyvelo.manage.problems import Problem
from pyvelo.manage.profile_refusals import applied_changes, profile_write
from pyvelo.manage.read import Seen
from pyvelo.manage.snapshot import EdgeWire, Snapshot, vco_id, vco_name
from pyvelo.manage.subinterface_refusals import (
    PortRow,
    deleted_by_switching,
    made_switched,
)


def _own_subinterfaces(edge: EdgeWire, port: PortRow) -> list[int]:
    """The subinterfaces that only *edge* has on *port*, which it does not override."""
    if edge_family(edge) != port.family:
        return []
    row = named_row(rows_at(module_data(edge, "deviceSettings"), *ROUTED), port.port)
    if row is None or row.get("override") is True:
        return []
    return sorted(
        number
        for sub in rows_at(row, "subinterfaces")
        if sub.get("override") is True
        and (number := whole(sub.get("subinterfaceId"))) is not None
    )


async def edge_subinterface_problems(
    client: VcoClientProtocol,
    documents: Documents,
    seen: Seen,
    snapshot: Snapshot,
    plan: Plan,
) -> list[Problem]:
    """Each port made switched on which an edge would lose its own subinterfaces.

    Reads a profile's edges only when *plan* makes a routed port of it switched. An
    edge that the run moves off the profile still counts: the move may come later.
    """
    removed = {
        vco_id(edge.record)
        for name in removed_edges(plan)
        if (edge := snapshot.edges.get(name)) is not None
    }
    problems: list[Problem] = []
    changes = applied_changes(plan)
    for profile in documents.profiles.values():
        key = ResourceKey("Profile", profile.name)
        wire = snapshot.profiles.get(profile.name)
        write = profile_write(profile, seen.get(key), wire, changes.get(key, []))
        if not (ports := list(made_switched(write))):
            continue
        edges = await edges_on(client, snapshot, key)
        problems += [
            Problem(
                documents.files.get(key),
                render_path(port.path),
                deleted_by_switching(
                    f"edge {vco_name(edge.record)} has its own on {port.port}:", own
                ),
            )
            for port in ports
            for edge in edges
            if vco_id(edge.record) not in removed
            and (own := _own_subinterfaces(edge, port))
        ]
    return problems
