"""The entries of an address group and a port group, one class per entry kind."""

from typing import Annotated, Any, Literal

from pydantic import Discriminator, Field, Tag

from pyvelo.core import Alias, VcoModel


def _address_entry_discriminator(v: Any) -> str:
    if isinstance(v, dict):
        if "domain" in v:
            return "domain"
        if "ip" in v:
            return "ip"
    # Fallback for already-parsed objects
    if hasattr(v, "domain"):
        return "domain"
    return "ip"


class IpAddressEntry(VcoModel):
    entry_type: Literal["ip"] = Field(default="ip", exclude=True)
    ip: str
    rule_type: Annotated[
        Literal["exact", "prefix", "netmask", "wildcard"], Alias("rule_type")
    ]
    mask: str


class DomainAddressEntry(VcoModel):
    entry_type: Literal["domain"] = Field(default="domain", exclude=True)
    domain: str


# Discriminated union of address entry types
AddressGroupEntry = Annotated[
    Annotated[IpAddressEntry, Tag("ip")] | Annotated[DomainAddressEntry, Tag("domain")],
    Discriminator(_address_entry_discriminator),
]


class TcpUdpPortEntry(VcoModel):
    entry_type: Literal["port"] = Field(default="port", exclude=True)
    proto: Literal[6, 17]
    port_low: Annotated[int, Alias("port_low")]
    port_high: Annotated[int, Alias("port_high")]


class IcmpPortEntry(VcoModel):
    entry_type: Literal["icmp"] = Field(default="icmp", exclude=True)
    proto: Literal[1, 58]
    type_: Annotated[int | None, Alias("type")] = None
    code_low: Annotated[int | None, Alias("code_low")] = None
    code_high: Annotated[int | None, Alias("code_high")] = None


# Discriminated union of port entry types
PortGroupEntry = Annotated[
    TcpUdpPortEntry | IcmpPortEntry,
    Discriminator("proto"),
]
