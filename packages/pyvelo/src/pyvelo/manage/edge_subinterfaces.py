"""Refusing a port change that deletes the subinterfaces only an edge has on the port.

Making the profile's port switched does, and so does moving the edge to a profile
where the port is switched, unless the edge overrides it. So does an override, whose
row is built from the profile's, also when a roll back writes it again.
"""

from collections.abc import Iterable, Iterator

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.core.json import whole
from pyvelo.manage.bindings.helpers import module_data, rows_at
from pyvelo.manage.bindings.interfaces_put import ROUTED
from pyvelo.manage.bindings.resources_get import edge_family
from pyvelo.manage.flatten import render_path
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.common import names_of
from pyvelo.manage.own_rules import edges_on
from pyvelo.manage.plan import Plan, removed_edges
from pyvelo.manage.problems import Problem
from pyvelo.manage.profile_refusals import (
    applied_changes,
    is_moved,
    profile_writes,
)
from pyvelo.manage.read import Seen
from pyvelo.manage.snapshot import EdgeWire, Snapshot, vco_id, vco_name
from pyvelo.manage.steps import holding
from pyvelo.manage.subinterface_refusals import (
    deleted_by_switching,
    made_switched,
)


def _own_subinterfaces(
    edge: EdgeWire, *, on_overridden_ports: bool = False
) -> dict[str, list[int]]:
    """The subinterfaces that only *edge* has, by port, of the ports it inherits.

    With *on_overridden_ports*, also of the ports it overrides.
    """
    found: dict[str, list[int]] = {}
    for row in rows_at(module_data(edge, "deviceSettings"), *ROUTED):
        if row.get("override") is True and not on_overridden_ports:
            continue
        numbers = sorted(
            number
            for sub in rows_at(row, "subinterfaces")
            if sub.get("override") is True
            and (number := whole(sub.get("subinterfaceId"))) is not None
        )
        port = row.get("name")
        if numbers and isinstance(port, str):
            found[port] = numbers
    return found


def _would_delete(what: str, numbers: Iterable[int]) -> str:
    """Why a run cannot do *what*: it deletes the edge's subinterfaces *numbers*."""
    return (
        f"{what} would delete the edge's own subinterfaces on it:"
        f" {names_of(map(str, numbers))}; delete them in the VCO first"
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
    for name, write in profile_writes(documents, seen, snapshot, changes).items():
        key = ResourceKey("Profile", name)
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
            and (own := _own_subinterfaces(edge).get(port.port))
        ]
    return problems


def override_subinterface_problems(
    documents: Documents, seen: Seen, snapshot: Snapshot, plan: Plan
) -> Iterator[Problem]:
    """Each port whose override *plan* writes, deleting the edge's own subinterfaces.

    The edge inherits the port now, or a roll back writes its override whole. Giving
    the override up is no problem: that removes what only an override carries.
    """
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
        own_by_port = _own_subinterfaces(edge, on_overridden_ports=True)
        for port in sorted(ports):
            if own := own_by_port.get(port):
                yield Problem(
                    documents.files.get(key),
                    render_path(("overrides", "interfaces", port)),
                    _would_delete(f"writing the override of {port}", own),
                )


def move_subinterface_problems(
    documents: Documents, seen: Seen, snapshot: Snapshot, plan: Plan
) -> Iterator[Problem]:
    """Each edge that *plan* moves to a profile where it loses its own subinterfaces.

    The profile counts as the run leaves it: its changes are written before the move.
    """
    changes = applied_changes(plan)
    writes = profile_writes(documents, seen, snapshot, changes)
    for name, file in documents.edges.items():
        key = ResourceKey("Edge", name)
        edge, write = snapshot.edges.get(name), writes.get(file.profile)
        if edge is None or write is None or not is_moved(changes.get(key, ())):
            continue
        for port, own in _own_subinterfaces(edge).items():
            if write.is_switched(file.model, port):
                yield Problem(
                    documents.files.get(key),
                    render_path(("profile",)),
                    _would_delete(
                        f"{port} is switched on profile {file.profile}, so moving"
                        " there",
                        own,
                    ),
                )
