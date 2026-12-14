"""The registered bindings, by what they read into."""

from collections import Counter
from collections.abc import Sequence
from typing import Final

from pydantic import BaseModel

from pyvelo.config.bindings.base import EdgeGuard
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
from pyvelo.config.bindings.resources import EDGE_LICENCE, EDGE_MODEL, EDGE_PROFILE
from pyvelo.config.bindings.vlans import VLANS
from pyvelo.config.bindings.vpn import VPN
from pyvelo.config.model import Edge, Profile
from pyvelo.config.model.edge import EdgeSegment
from pyvelo.config.model.profile import Segment

FIXED: Final = ("kind", "name")


def checked(
    fields: Sequence[str], kind: type[BaseModel], fixed: Sequence[str] = ()
) -> None:
    """ValueError naming each of *fields* read twice or that *kind* lacks."""
    unknown = sorted({f for f in fields if f not in kind.model_fields or f in fixed})
    repeated = sorted(f for f, count in Counter(fields).items() if count > 1)
    problems = [f"no field {f!r} to read into" for f in unknown]
    problems += [f"{f!r} is read by more than one binding" for f in repeated]
    if problems:
        raise ValueError(f"{kind.__name__} bindings: {'; '.join(problems)}")


PROFILE: Final = (VLANS, INTERFACES)
checked([b.field for b in PROFILE], Profile, FIXED)
PROFILE_SEGMENT: Final = (
    VPN,
    CLOUD_SECURITY,
    FIREWALL,
    BUSINESS_POLICY,
    DEFAULT_RULE_ACTIONS,
)
checked([b.field for b in PROFILE_SEGMENT], Segment)
EDGE: Final = (EDGE_PROFILE, EDGE_MODEL, EDGE_LICENCE, EDGE_VLANS, EDGE_INTERFACES)
checked([b.field for b in EDGE], Edge, FIXED)
EDGE_SEGMENT: Final = (BGP,)
checked([b.field for b in EDGE_SEGMENT], EdgeSegment)
EDGE_GUARDS: Final[list[EdgeGuard]] = [own_firewall, own_business_policy]
