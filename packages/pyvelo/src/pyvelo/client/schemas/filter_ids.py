"""Integer edge and link IDs, as the identifiers the VCO's filters compare."""

from typing import Final

from pyvelo.client.filters.spec import IdOf
from pyvelo.core.identity import EdgeIdentity, LinkIdentity

EDGE_LOGICAL_ID: Final[IdOf[EdgeIdentity]] = IdOf(
    EdgeIdentity,
    by=lambda edge: edge.id,
    vco=lambda edge: str(edge.logical_id),
    vco_field="edgeLogicalId",
)
LINK_INTERNAL_ID: Final[IdOf[LinkIdentity]] = IdOf(
    LinkIdentity,
    by=lambda link: link.id,
    vco=lambda link: str(link.internal_id),
    vco_field="linkLogicalId",
)
