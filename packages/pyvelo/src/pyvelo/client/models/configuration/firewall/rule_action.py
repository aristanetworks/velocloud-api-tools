"""The action of an outbound firewall rule and of an inbound (NAT) rule."""

from typing import Annotated

from pydantic import MISSING

from pyvelo.core import Alias, VcoModel
from pyvelo.engine import annotations as rules

from .common import FirewallInboundRuleActionType, FirewallRuleAction


class OutboundRuleAction(VcoModel):
    allow_or_deny: Annotated[FirewallRuleAction, Alias("allow_or_deny")]


class InboundNatSettings(VcoModel):
    lan_ip: Annotated[str, Alias("lan_ip"), rules.IPV6_TEXT]
    lan_port: Annotated[int | None, Alias("lan_port")] = None
    outbound: bool | MISSING = MISSING


class InboundRuleAction(VcoModel):
    type_: Annotated[FirewallInboundRuleActionType, Alias("type")]
    nat: InboundNatSettings | MISSING = MISSING
    interface: Annotated[
        str | MISSING,
        rules.RefersTo(
            "interface",
            beside="subinterfaceId",
            segment_at="segmentId",
            per_segment=True,
        ),
    ] = MISSING
    segment_id: Annotated[int | MISSING, rules.RefersTo("segment")] = MISSING
    subinterface_id: int | MISSING = MISSING
