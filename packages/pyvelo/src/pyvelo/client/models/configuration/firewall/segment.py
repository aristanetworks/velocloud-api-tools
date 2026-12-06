"""A segment of the ``firewall`` module: its logging flag and rules."""

from typing import Annotated

from pydantic import Field

from pyvelo.client.models.configuration.common import SegmentMetadata
from pyvelo.core import Additive, Alias, Layered, Unconverted, kind_default
from pyvelo.core.fields import KeyField
from pyvelo.core.layers import L

from .rules import FirewallInboundRule, FirewallOutboundRule


class FirewallSegment(Layered[L]):
    segment: SegmentMetadata
    firewall_logging_enabled: Annotated[
        Unconverted[bool | None], Alias("firewall_logging_enabled")
    ] = kind_default(None)
    outbound: Annotated[
        Additive[list[FirewallOutboundRule]],
        KeyField("name", alt="rule_logical_id", renames=True),
    ] = kind_default(factory=list)
    inbound: Annotated[
        list[FirewallInboundRule],
        KeyField("name", alt="rule_logical_id", renames=True),
    ] = Field(default_factory=list)
