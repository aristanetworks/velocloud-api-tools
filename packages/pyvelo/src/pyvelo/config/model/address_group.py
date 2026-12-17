"""A named group of IPv4 prefixes and domains that rules can match."""

from ipaddress import IPv4Network
from typing import Annotated, Final, Literal, Self

from pydantic import StringConstraints, model_validator

from pyvelo.config.model.common import (
    Name,
    RenamedFrom,
    SortedSet,
    UserModel,
    refuse,
)

_DOMAIN: Final = r"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$"

type Domain = Annotated[str, StringConstraints(pattern=_DOMAIN)]


class AddressGroup(UserModel):
    """A named group of IPv4 prefixes and domains; at least one entry in all."""

    kind: Literal["AddressGroup"]
    """Always AddressGroup."""
    version: Literal[1] = 1
    """The file format version; always 1."""
    name: Name
    """The group's name, which rules use to refer to it."""
    renamed_from: RenamedFrom = None
    prefixes: SortedSet[IPv4Network] = ()
    """The IPv4 prefixes in the group, such as 10.99.0.0/16."""
    domains: SortedSet[Domain] = ()
    """Host names in the group, such as login.example.com; case kept, no wildcards."""

    @model_validator(mode="after")
    def _not_empty(self) -> Self:
        if not self.prefixes and not self.domains:
            refuse([(("prefixes",), "the group is empty; list prefixes or domains")])
        return self
