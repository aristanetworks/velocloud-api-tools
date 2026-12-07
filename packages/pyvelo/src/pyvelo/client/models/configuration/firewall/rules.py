"""The outbound, inbound and inbound IPv6 firewall rules: a match and an action."""

import uuid
from typing import Annotated, Any

from pydantic import MISSING

from pyvelo.core import ServerOwned, VcoModel
from pyvelo.core.fields import Resolvable
from pyvelo.core.identity import SecurityServiceGroupIdentity

from .rule_action import InboundRuleAction, OutboundRuleAction
from .rule_match import InboundRuleMatch, InboundRuleMatchV6, OutboundRuleMatch


class FirewallOutboundRule(VcoModel):
    name: str
    match: OutboundRuleMatch
    action: OutboundRuleAction
    rule_logical_id: Annotated[str | MISSING, ServerOwned()] = MISSING
    logging_enabled: bool = False
    hosted_logging_enabled: bool | MISSING = MISSING
    syslog_forwarding_enabled: bool | MISSING = MISSING

    security_service_group: Annotated[
        uuid.UUID | None,
        Resolvable(SecurityServiceGroupIdentity, lambda i: i.logical_id),
    ] = None

    comments: list[dict[str, Any]] | None = None


class FirewallInboundRule(VcoModel):
    name: str
    match: InboundRuleMatch
    action: InboundRuleAction
    rule_logical_id: Annotated[str | MISSING, ServerOwned()] = MISSING
    logging_enabled: bool = False


class FirewallInboundRuleV6(VcoModel):
    name: str
    match: InboundRuleMatchV6
    action: InboundRuleAction
    rule_logical_id: Annotated[str | MISSING, ServerOwned()] = MISSING
    logging_enabled: bool = False
