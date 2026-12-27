"""The ``WAN`` module's data: the Edge's networks and links."""

from pydantic import MISSING

from pyvelo.core import VcoModel

from .link import WanLink
from .network import WanNetwork


class WanData(VcoModel):
    networks: list[WanNetwork] | MISSING = MISSING
    links: list[WanLink] | MISSING = MISSING
