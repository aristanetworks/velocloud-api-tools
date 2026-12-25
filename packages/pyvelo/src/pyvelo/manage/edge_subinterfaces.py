"""Refusing a port change that deletes the subinterfaces only an edge has on the port.

Making the profile's port switched does, unless the edge overrides it; so does an
override, whose row is built from the profile's.
"""

from collections.abc import Iterator

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.core.json import whole
from pyvelo.manage.bindings.helpers import module_data, named_row, rows_at
from pyvelo.manage.bindings.interfaces_put import ROUTED
from pyvelo.manage.bindings.resources_get import edge_family
from pyvelo.manage.flatten import render_path
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.common import names_of
from pyvelo.manage.own_rules import edges_on
from pyvelo.manage.plan import Plan, removed_edges
from pyvelo.manage.problems import Problem
from pyvelo.manage.profile_refusals import applied_changes, profile_write
from pyvelo.manage.read import Seen
from pyvelo.manage.snapshot import EdgeWire, Snapshot, vco_id, vco_name
from pyvelo.manage.steps import holding
from pyvelo.manage.subinterface_refusals import (
    deleted_by_switching,
    made_switched,
)


def _own_subinterfaces(edge: EdgeWire, port: str) -> list[int]:
    """The subinterfaces that only *edge* has on *port*, which it does not override."""
    row = named_row(rows_at(module_data(edge, "deviceSettings"), *ROUTED), port)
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
            and edge_family(edge) == port.family
            and (own := _own_subinterfaces(edge, port.port))
        ]
    return problems


def override_subinterface_problems(
    documents: Documents, seen: Seen, snapshot: Snapshot, plan: Plan
) -> Iterator[Problem]:
    """Each port that *plan* makes an edge override, deleting its own subinterfaces."""
    for key, changes in applied_changes(plan).items():
        edge = snapshot.edges.get(key.name) if key.kind == "Edge" else None
        held = seen[key].held if key in seen else {}
        if edge is None or holding("Edge", held, "deviceSettings") is not None:
            continue
        ports: set[str] = set()
        for change in changes:
            match change.path:
                case ("overrides", "interfaces", port, *_):
                    ports.add(port)
                case _:
                    pass
        for port in sorted(ports):
            if own := _own_subinterfaces(edge, port):
                yield Problem(
                    documents.files.get(key),
                    render_path(("overrides", "interfaces", port)),
                    f"overriding {port} would delete the edge's own subinterfaces on"
                    f" it: {names_of(map(str, own))}; delete them in the VCO first",
                )
