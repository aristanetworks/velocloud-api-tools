"""Profile VLAN changes the VCO would carry into a managed edge's own VLAN rows.

own row = an edge VLAN row with `override` true: a take-over of a profile VLAN, or a
    local VLAN when the profile has no row with its VLAN ID.
"""

from collections.abc import Iterator, Mapping
from pathlib import PurePosixPath

from pyvelo.config.bindings.vlans_get import networks, vlan_id_of, vlan_names
from pyvelo.config.flatten import render_path
from pyvelo.config.load import Documents
from pyvelo.config.model import ResourceKey
from pyvelo.config.problems import Problem
from pyvelo.config.snapshot import EdgeWire, Snapshot, vco_name
from pyvelo.core.json import Json


def profile_vlan_problems(
    documents: Documents, snapshot: Snapshot
) -> Iterator[Problem]:
    """Each profile VLAN removed or added while a managed edge has an own row for it."""
    for name, edge in documents.edges.items():
        wire = snapshot.edges.get(name)
        profile = documents.profiles.get(edge.profile)
        if wire is None or wire.profile is None or profile is None:
            continue
        if vco_name(wire.profile.record) != edge.profile:
            continue
        file = documents.files.get(ResourceKey("Profile", profile.name))
        had = vlan_names(wire.profile)
        new = {n: v.vlan_id for n, v in profile.vlans.items() if v.vlan_id not in had}
        kept = {v.vlan_id for v in profile.vlans.values()}
        for row in _own_rows(wire):
            vlan_id = vlan_id_of(row)
            if vlan_id is None:
                continue
            if vlan_id in had:
                if vlan_id not in kept:
                    yield _removed(file, ", ".join(had[vlan_id]), vlan_id, edge.name)
            else:
                yield from _added(file, new, edge.name, row.get("name"), vlan_id)


def _own_rows(wire: EdgeWire) -> Iterator[Mapping[str, Json]]:
    return (row for row in networks(wire) if row.get("override") is True)


def _removed(file: PurePosixPath | None, name: str, vlan_id: int, edge: str) -> Problem:
    return Problem(
        file,
        render_path(("vlans", name)),
        f"removing VLAN {name} (VLAN ID {vlan_id}) is refused while edge {edge} takes"
        " it over in the VCO, which would keep it as the edge's own VLAN; give it back"
        " on the edge first",
    )


def _added(
    file: PurePosixPath | None,
    new: Mapping[str, int],
    edge: str,
    own: Json,
    vlan_id: int,
) -> Iterator[Problem]:
    for name, new_id in new.items():
        same = "VLAN ID" if new_id == vlan_id else "name" if name == own else None
        if same is None:
            continue
        yield Problem(
            file,
            render_path(("vlans", name)),
            f"adding VLAN {name} (VLAN ID {new_id}) is refused while edge {edge} has"
            f" its own VLAN {own} with the same {same} in the VCO, which would take"
            " the profile's VLAN over in its place; remove it from the edge first",
        )
