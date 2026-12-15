"""Values the files leave out: a new edge's licence comes from target.yaml."""

from collections.abc import Mapping
from dataclasses import replace

from pyvelo.config.flatten import Flat
from pyvelo.config.load import Documents
from pyvelo.config.model import Edge, ResourceKey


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
    """*desired* with each edge's missing licence: the VCO's, else the target's."""
    edges = {name: _edge(desired, observed, name) for name in desired.edges}
    return replace(desired, edges=edges)
