"""The registered bindings, by what they read into."""

from collections.abc import Callable, Mapping, Sequence
from typing import Final, NamedTuple, Protocol

from pydantic import BaseModel

from pyvelo.config.bindings.base import EdgeGuard, Names, Read, Source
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
    ADDRESS_GROUP_DOMAINS,
    ADDRESS_GROUP_PREFIXES,
    EDGE_LICENCE,
    EDGE_MODEL,
    EDGE_PROFILE,
    ignored_family,
)
from pyvelo.config.bindings.service_group_wire import (
    SERVICE_GROUP_ICMP,
    SERVICE_GROUP_ICMPV6,
    SERVICE_GROUP_TCP,
    SERVICE_GROUP_UDP,
)
from pyvelo.config.bindings.vlans_get import VLANS
from pyvelo.config.bindings.vpn_get import VPN
from pyvelo.config.bindings.wan_links_get import WAN_LINKS
from pyvelo.config.model import AddressGroup, Edge, Profile, ServiceGroup
from pyvelo.config.model.common import repeated
from pyvelo.config.model.edge import EdgeSegment
from pyvelo.config.model.profile import Segment
from pyvelo.config.ownership import Kind, ObjectGroupKind
from pyvelo.core.json import Json

FIXED: Final = ("kind", "name")


class RegisteredBinding(Protocol):
    """A registered binding, resource or segment, as its field and source."""

    @property
    def field(self) -> str:
        """The field it reads into."""
        ...

    @property
    def source(self) -> Source:
        """The module or record it reads from."""
        ...


class ObjectGroupBinding(RegisteredBinding, Protocol):
    """A binding that reads one field from an object group's row."""

    @property
    def get(self) -> Callable[[dict[str, Json], Names], Read[object]]:
        """The read of the field from the row."""
        ...


def checked[B: RegisteredBinding](
    registry: tuple[B, ...], kind: type[BaseModel], fixed: Sequence[str] = ()
) -> tuple[B, ...]:
    """*registry*, or ValueError naming each field it reads twice or *kind* lacks."""
    fields = [binding.field for binding in registry]
    unknown = sorted({f for f in fields if f not in kind.model_fields or f in fixed})
    problems = [f"no field {f!r} to read into" for f in unknown]
    problems += [f"{f!r} is read by more than one binding" for f in repeated(fields)]
    if problems:
        raise ValueError(f"{kind.__name__} bindings: {'; '.join(problems)}")
    return registry


PROFILE: Final = checked((VLANS, INTERFACES), Profile, FIXED)
PROFILE_SEGMENT: Final = checked(
    (VPN, CLOUD_SECURITY, FIREWALL, BUSINESS_POLICY, DEFAULT_RULE_ACTIONS), Segment
)
EDGE: Final = checked(
    (EDGE_PROFILE, EDGE_MODEL, EDGE_LICENCE, EDGE_VLANS, EDGE_INTERFACES, WAN_LINKS),
    Edge,
    FIXED,
)
EDGE_SEGMENT: Final = checked((BGP,), EdgeSegment)
ADDRESS_GROUP: Final = checked(
    (ADDRESS_GROUP_PREFIXES, ADDRESS_GROUP_DOMAINS), AddressGroup, FIXED
)
SERVICE_GROUP: Final = checked(
    (SERVICE_GROUP_TCP, SERVICE_GROUP_UDP, SERVICE_GROUP_ICMP, SERVICE_GROUP_ICMPV6),
    ServiceGroup,
    FIXED,
)
OBJECT_GROUPS: Final[Mapping[ObjectGroupKind, tuple[ObjectGroupBinding, ...]]] = {
    "AddressGroup": ADDRESS_GROUP,
    "ServiceGroup": SERVICE_GROUP,
}
"""Each object group kind's bindings, all read from the group's object row."""
RECORD_FIELDS: Final = frozenset(b.field for b in EDGE if b.source == "record")
EDGE_GUARDS: Final[list[EdgeGuard]] = [
    ignored_family,
    own_firewall,
    own_business_policy,
]


class Registries(NamedTuple):
    """A kind's bindings: its resource fields and its per-segment fields."""

    resource: tuple[RegisteredBinding, ...]
    segment: tuple[RegisteredBinding, ...]


BY_KIND: Final[Mapping[Kind, Registries]] = {
    "Profile": Registries(PROFILE, PROFILE_SEGMENT),
    "Edge": Registries(EDGE, EDGE_SEGMENT),
    "AddressGroup": Registries(ADDRESS_GROUP, ()),
    "ServiceGroup": Registries(SERVICE_GROUP, ()),
}
