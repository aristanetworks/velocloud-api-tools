"""The ``WAN`` module's data: the Edge's networks and links."""

from typing import Annotated

from pydantic import MISSING

from pyvelo.core import VcoModel
from pyvelo.core.fields import EdgeLocal, KeyField
from pyvelo.engine import annotations as rules
from pyvelo.engine.annotations import BelongsTo, Generated, PairedBy

from .link import WanLink
from .network import WanNetwork


class WanData(VcoModel):
    networks: Annotated[
        list[WanNetwork] | MISSING,
        KeyField("internal_id", "addressing_version", label="name", renames=True),
        EdgeLocal,
        PairedBy(("name", "interface"), renamed="name"),
        BelongsTo("links", "internal_id"),
        rules.Layering("edge_only"),
        rules.NoDefault(),
    ] = MISSING
    links: Annotated[
        list[WanLink] | MISSING,
        KeyField("internal_id", "addressing_version", label="name", renames=True),
        EdgeLocal,
        PairedBy(("name", "interfaces"), renamed="name"),
        Generated("discovery", ("AUTO_DISCOVERED",), absent=True),
        rules.Layering("edge_only"),
        rules.NoDefault(),
    ] = MISSING
