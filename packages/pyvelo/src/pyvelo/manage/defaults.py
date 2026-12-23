"""Values the files leave out: an edge's licence, a firewall rule's comments."""

from collections.abc import Mapping
from dataclasses import replace

from pyvelo.manage.flatten import Flat
from pyvelo.manage.load import Documents
from pyvelo.manage.model import Edge, ResourceKey
from pyvelo.manage.rule_comments import with_comments_kept


def _edge(desired: Documents, observed: Mapping[ResourceKey, Flat], name: str) -> Edge:
    edge = desired.edges[name]
    if edge.licence is not None:
        return edge
    seen = observed.get(ResourceKey("Edge", name))
    licence = desired.target.licence if seen is None else seen.leaves.get(("licence",))
    return edge.model_copy(
        update={"licence": licence if isinstance(licence, str) else None}
    )


def with_defaults(
    desired: Documents, observed: Mapping[ResourceKey, Flat]
) -> Documents:
    """*desired* with each edge's missing licence and each rule's missing comments.

    A licence is the VCO's, else the target's; comments are the VCO's.
    """
    edges = {name: _edge(desired, observed, name) for name in desired.edges}
    profiles = {
        name: with_comments_kept(profile, observed.get(ResourceKey("Profile", name)))
        for name, profile in desired.profiles.items()
    }
    return replace(desired, edges=edges, profiles=profiles)
