"""The registered bindings, by what they read into."""

from typing import Final

from pyvelo.config.bindings.base import (
    EdgeBinding,
    EdgeGuard,
    EdgeSegmentBinding,
    ProfileBinding,
    ProfileSegmentBinding,
)
from pyvelo.config.bindings.bgp import BGP
from pyvelo.config.bindings.business_policy import (
    BUSINESS_POLICY,
    DEFAULT_RULE_ACTIONS,
)
from pyvelo.config.bindings.cloud_security import CLOUD_SECURITY
from pyvelo.config.bindings.edge_interfaces import EDGE_INTERFACES
from pyvelo.config.bindings.edge_rules import own_business_policy, own_firewall
from pyvelo.config.bindings.edge_vlans import EDGE_VLANS
from pyvelo.config.bindings.firewall import FIREWALL
from pyvelo.config.bindings.interfaces import INTERFACES
from pyvelo.config.bindings.resources import EdgeIdentity
from pyvelo.config.bindings.vlans import VLANS
from pyvelo.config.bindings.vpn import VPN

PROFILE: Final[list[ProfileBinding[object]]] = [VLANS, INTERFACES]
PROFILE_SEGMENT: Final[list[ProfileSegmentBinding[object]]] = [
    VPN,
    CLOUD_SECURITY,
    FIREWALL,
    BUSINESS_POLICY,
    DEFAULT_RULE_ACTIONS,
]
EDGE: Final[list[EdgeBinding[object]]] = [
    EdgeIdentity("profile"),
    EdgeIdentity("model"),
    EdgeIdentity("licence"),
    EDGE_VLANS,
    EDGE_INTERFACES,
]
EDGE_SEGMENT: Final[list[EdgeSegmentBinding[object]]] = [BGP]
EDGE_GUARDS: Final[list[EdgeGuard]] = [own_firewall, own_business_policy]
