"""Edges that cannot be written while their profile keeps a VLAN the files give up.

kept VLAN = a profile VLAN whose removal or new name the run cannot write. The VCO
refuses an edge's settings while a VLAN with an address per edge has none on a port.
"""

from collections.abc import Iterator

from pyvelo.manage.bindings.switched_rows import profile_vlan_ports
from pyvelo.manage.checks.proposed_run import ProposedRun
from pyvelo.manage.flatten import entry_of, render_path
from pyvelo.manage.local_vlan_waits import (
    by_name,
    kept_vlans,
    local_vlans_waiting,
)
from pyvelo.manage.markers import map_keys
from pyvelo.manage.model import Edge, Profile, ResourceKey
from pyvelo.manage.model.edge import stays_on
from pyvelo.manage.model.edge_overrides import (
    LOCAL_VLANS,
    VLAN_ADDRESSES,
    VLAN_OVERRIDES,
)
from pyvelo.manage.model.vlan import PerEdge, vlan_label
from pyvelo.manage.problems import Problem


def _addressed(run: ProposedRun, edge: ResourceKey, profile: str) -> set[int]:
    """The VLANs of *profile* that *edge* has an address for: none if not on it.

    One that cannot be read counts: it stays as stored.
    """
    seen = run.seen.get(edge)
    if (
        seen is None
        or not isinstance(seen.value, Edge)
        or not stays_on(profile, seen.value, seen.held)
    ):
        return set()
    maps = (VLAN_ADDRESSES, VLAN_OVERRIDES)
    held = (entry_of(at, path) for path in maps for at in seen.held)
    return {
        *(int(vlan) for path in maps for vlan in map_keys(seen.value, path)),
        *(int(vlan) for vlan in held if vlan is not None),
    }


def kept_vlan_problems(run: ProposedRun) -> Iterator[Problem]:
    """Each kept VLAN that an edge has no address for or that a new edge needs."""
    comparisons = {found.key: found for found in run.plan.resources}
    wanted = dict(run.documents.resources())
    for name, edge in run.documents.edges.items():
        key, on = ResourceKey("Edge", name), ResourceKey("Profile", edge.profile)
        profile, stored = comparisons.get(on), run.seen.get(on)
        if profile is None or stored is None or not isinstance(stored.value, Profile):
            continue
        kept = kept_vlans(profile, wanted, run.seen)
        if key not in run.seen:
            for vlan, why in local_vlans_waiting(edge, kept, by_name(kept)):
                yield Problem(
                    run.documents.files.get(key),
                    render_path((*LOCAL_VLANS, str(vlan))),
                    f"profile {edge.profile} keeps VLAN {why.vlan}, whose"
                    f" {why.vlan.change} is held, and this edge is new; make the"
                    " profile readable first",
                )
        removed = {vlan for vlan, why in kept.items() if why.vlan.change == "removal"}
        written = run.after.moves(name) or run.after.changes_in(key, "deviceSettings")
        if not removed or not written:
            continue
        wire = run.snapshot.profiles[edge.profile]
        for vlan in sorted(removed - _addressed(run, key, edge.profile)):
            settings = stored.value.vlans[vlan]
            ports = profile_vlan_ports(wire, edge.model, vlan)
            if isinstance(settings.addressing, PerEdge) and not (
                edge.interfaces.keys().isdisjoint(ports)
            ):
                yield Problem(
                    run.documents.files.get(key),
                    render_path((*VLAN_ADDRESSES, str(vlan))),
                    f"profile {edge.profile} keeps {vlan_label(vlan, settings.name)},"
                    " whose removal is held, and this edge has no address for it;"
                    " make the profile readable first",
                )
