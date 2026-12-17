"""A named group of IPv4 prefixes that rules can match."""

from ipaddress import IPv4Network
from typing import Annotated, Literal

from pydantic import Field

from pyvelo.config.model.common import Name, SortedSet, UserModel


class AddressGroup(UserModel):
    """A named group of IPv4 prefixes."""

    kind: Literal["AddressGroup"]
    """Always AddressGroup."""
    version: Literal[1] = 1
    """The file format version; always 1."""
    name: Name
    """The group's name, which rules use to refer to it."""
    renamed_from: Annotated[Name | None, Field(exclude=True)] = None
    """The name this resource had before; the run renames it in the VCO."""
    prefixes: Annotated[SortedSet[IPv4Network], Field(min_length=1)]
    """The IPv4 prefixes in the group, such as 10.99.0.0/16; at least one."""
