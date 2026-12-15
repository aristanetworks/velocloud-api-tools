"""The registered bindings, by what they read into."""

from collections import Counter
from collections.abc import Mapping, Sequence
from ipaddress import IPv4Network
from typing import Final, NamedTuple, Protocol

from pydantic import BaseModel

from pyvelo.config.bindings.base import Binding, EdgeGuard, SegmentBinding
from pyvelo.config.bindings.bgp_get import BGP
from pyvelo.config.bindings.business_policy_get import (
    BUSINESS_POLICY,
    DEFAULT_RULE_ACTIONS,
)
from pyvelo.config.bindings.cloud_security_get import CLOUD_SECURITY
from pyvelo.config.bindings.edge_interfaces_get import EDGE_INTERFACES
from pyvelo.config.bindings.edge_rules_get import own_business_policy, own_firewall
from pyvelo.config.bindings.edge_vlans_get import EDGE_VLANS
from pyvelo.config.bindings.firewall_get import FIREWALL
from pyvelo.config.bindings.interfaces_get import INTERFACES
from pyvelo.config.bindings.resources_get import (
    ADDRESS_GROUP_PREFIXES,
    EDGE_LICENCE,
    EDGE_MODEL,
    EDGE_PROFILE,
)
from pyvelo.config.bindings.vlans_get import VLANS
from pyvelo.config.bindings.vpn_get import VPN
from pyvelo.config.model import AddressGroup, Edge, Profile
from pyvelo.config.model.edge import Bgp, EdgeInterface, EdgeSegment, EdgeVlan
from pyvelo.config.model.policy import (
    BusinessPolicyRule,
    DefaultRuleAction,
    DefaultRuleName,
)
from pyvelo.config.model.profile import (
    CloudSecurity,
    FirewallRule,
    ModelSettings,
    Segment,
    Vlan,
    Vpn,
)
from pyvelo.config.ownership import Kind
from pyvelo.config.snapshot import EdgeWire, ProfileWire
from pyvelo.core.json import Json

FIXED: Final = ("kind", "name")


class _Reads(Protocol):
    @property
    def field(self) -> str: ...


def checked[B: _Reads](
    registry: tuple[B, ...], kind: type[BaseModel], fixed: Sequence[str] = ()
) -> tuple[B, ...]:
    """*registry*, or ValueError naming each field it reads twice or *kind* lacks."""
    fields = [binding.field for binding in registry]
    unknown = sorted({f for f in fields if f not in kind.model_fields or f in fixed})
    repeated = sorted(f for f, count in Counter(fields).items() if count > 1)
    problems = [f"no field {f!r} to read into" for f in unknown]
    problems += [f"{f!r} is read by more than one binding" for f in repeated]
    if problems:
        raise ValueError(f"{kind.__name__} bindings: {'; '.join(problems)}")
    return registry


PROFILE: Final = checked((VLANS, INTERFACES), Profile, FIXED)
PROFILE_SEGMENT: Final = checked(
    (VPN, CLOUD_SECURITY, FIREWALL, BUSINESS_POLICY, DEFAULT_RULE_ACTIONS), Segment
)
EDGE: Final = checked(
    (EDGE_PROFILE, EDGE_MODEL, EDGE_LICENCE, EDGE_VLANS, EDGE_INTERFACES), Edge, FIXED
)
EDGE_SEGMENT: Final = checked((BGP,), EdgeSegment)
ADDRESS_GROUP: Final = checked((ADDRESS_GROUP_PREFIXES,), AddressGroup, FIXED)
RECORD_FIELDS: Final = frozenset(b.field for b in EDGE if b.source == "record")
EDGE_GUARDS: Final[list[EdgeGuard]] = [own_firewall, own_business_policy]


type RegisteredBinding = (
    Binding[ProfileWire, dict[str, Vlan]]
    | Binding[ProfileWire, dict[str, ModelSettings]]
    | Binding[EdgeWire, str | None]
    | Binding[EdgeWire, Json]
    | Binding[EdgeWire, dict[str, EdgeVlan]]
    | Binding[EdgeWire, dict[str, EdgeInterface]]
    | Binding[dict[str, Json], tuple[IPv4Network, ...]]
)
type RegisteredSegmentBinding = (
    SegmentBinding[ProfileWire, Vpn | None]
    | SegmentBinding[ProfileWire, CloudSecurity | None]
    | SegmentBinding[ProfileWire, tuple[FirewallRule, ...]]
    | SegmentBinding[ProfileWire, tuple[BusinessPolicyRule, ...]]
    | SegmentBinding[ProfileWire, dict[DefaultRuleName, DefaultRuleAction]]
    | SegmentBinding[EdgeWire, Bgp | None]
)


class Registries(NamedTuple):
    """A kind's bindings: its resource fields and its per-segment fields."""

    resource: tuple[RegisteredBinding, ...]
    segment: tuple[RegisteredSegmentBinding, ...]


BY_KIND: Final[Mapping[Kind, Registries]] = {
    "Profile": Registries(PROFILE, PROFILE_SEGMENT),
    "Edge": Registries(EDGE, EDGE_SEGMENT),
    "AddressGroup": Registries(ADDRESS_GROUP, ()),
}
