"""The traffic a rule matches: the part firewall and business policy rules share.

Endpoint: one side of a rule, an IPv4 prefix or groups by name.
"""

from collections.abc import Mapping
from ipaddress import IPv4Network
from typing import Annotated, Final, Literal, Self, get_args

from pydantic import Discriminator, Tag, model_validator

from pyvelo.config.model.common import FieldProblem, Name, Ports, UserModel, refuse
from pyvelo.config.model.service_group import PROTOCOLS
from pyvelo.config.ownership import Ref

type Protocol = Literal["tcp", "udp", "gre", "icmp"]
type Side = Literal["source", "destination"]
type _PortsField = Literal["source_ports", "destination_ports"]
type _Excluded = _PortsField | Literal["protocol"]

PROTOCOL_NUMBERS: Final[Mapping[Protocol, int]] = {
    "tcp": PROTOCOLS["tcp"],
    "udp": PROTOCOLS["udp"],
    "gre": 47,
    "icmp": PROTOCOLS["icmp"],
}
"""Each protocol's IP protocol number, as a rule stores it."""
_PORTLESS: Final[frozenset[Protocol]] = frozenset({"gre", "icmp"})
_PORTS_FIELDS: Final[tuple[_PortsField, ...]] = get_args(_PortsField.__value__)
_GROUP_EXCLUDES: Final[Mapping[Side, tuple[_Excluded, ...]]] = {
    "source": ("source_ports",),
    "destination": ("destination_ports", "protocol"),
}


class GroupRef(UserModel):
    """Groups, by name: an address group, a service group or both."""

    address_group: Annotated[Name, Ref("AddressGroup")] | None = None
    """An address group, by name; absent matches any address."""
    service_group: Annotated[Name, Ref("ServiceGroup")] | None = None
    """A service group, by name; absent matches any protocol and port."""

    @model_validator(mode="after")
    def _names_a_group(self) -> Self:
        if self.address_group is None and self.service_group is None:
            raise ValueError("name an address_group, a service_group or both")
        return self


def _prefix_or_groups(value: object) -> Literal["<prefix>", "<groups>"]:
    return "<groups>" if isinstance(value, Mapping | GroupRef) else "<prefix>"


type Endpoint = Annotated[
    Annotated[IPv4Network, Tag("<prefix>")] | Annotated[GroupRef, Tag("<groups>")],
    Discriminator(_prefix_or_groups),
]
"""One side of a rule: an IPv4 prefix, or groups by name."""


class RuleMatch(UserModel):
    """The traffic a rule matches; with nothing given, any traffic."""

    application: str | None = None
    """An application by the name the VCO shows, such as Salesforce; absent: any."""
    source: Endpoint | None = None
    """An IPv4 prefix or groups; absent matches any source."""
    destination: Endpoint | None = None
    """An IPv4 prefix or groups; absent matches any destination."""
    protocol: Protocol | None = None
    """tcp, udp, gre or icmp; absent matches any protocol."""
    source_ports: Ports | None = None
    """One source port or a range; absent matches any source port."""
    destination_ports: Ports | None = None
    """One destination port or a range; absent matches any destination port."""

    @property
    def sides(self) -> Mapping[Side, Endpoint | None]:
        """The source and the destination, by side."""
        return {"source": self.source, "destination": self.destination}

    @property
    def prefix_sides(self) -> tuple[Side, ...]:
        """The sides given as an IPv4 prefix."""
        return tuple(s for s, end in self.sides.items() if isinstance(end, IPv4Network))

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        stated = {
            name
            for name, value in {
                "source_ports": self.source_ports,
                "destination_ports": self.destination_ports,
                "protocol": self.protocol,
            }.items()
            if value is not None
        }
        problems: list[FieldProblem] = [
            (
                (name,),
                (
                    f"{side} names a group, and a side matches by groups or by"
                    f" address and ports, not both; drop {name}"
                ),
            )
            for side, end in self.sides.items()
            if isinstance(end, GroupRef)
            for name in _GROUP_EXCLUDES[side]
            if name in stated
        ]
        if self.protocol in _PORTLESS:
            problems += [
                ((name,), f"protocol {self.protocol} has no ports; drop {name}")
                for name in _PORTS_FIELDS
                if name in stated
            ]
        refuse(problems)
        return self
