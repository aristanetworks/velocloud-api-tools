"""A named group of IPv4 prefixes and domains that rules can match."""

from ipaddress import IPv4Network
from typing import Annotated, Literal, Self

from pydantic import AfterValidator, model_validator

from pyvelo.manage.model.common import (
    ObjectName,
    RenamedFrom,
    SortedSet,
    UserModel,
    is_domain_name,
    refuse,
    repeated,
)


def _host_name(value: str) -> str:
    if "." not in value or not is_domain_name(value):
        raise ValueError(
            f"{value!r} is no host name; write two or more labels of letters,"
            " digits and inner hyphens joined by dots, such as login.example.com"
        )
    if value.rsplit(".", 1)[-1].isdigit():
        raise ValueError(f"{value!r} is an address; list it under prefixes")
    return value


type Domain = Annotated[str, AfterValidator(_host_name)]


class AddressGroup(UserModel):
    """A named group of IPv4 prefixes and domains; at least one entry in all."""

    kind: Literal["AddressGroup"]
    """Always AddressGroup."""
    version: Literal[1] = 1
    """The file format version; always 1."""
    name: ObjectName
    """The group's name, which rules use to refer to it; unique ignoring case."""
    renamed_from: RenamedFrom = None
    prefixes: SortedSet[IPv4Network] = ()
    """IPv4 prefixes such as 10.99.0.0/16, each once; none with host bits set."""
    domains: SortedSet[Domain] = ()
    """Host names in the group, such as login.example.com; case kept, no wildcards."""

    @model_validator(mode="after")
    def _not_empty(self) -> Self:
        if not self.prefixes and not self.domains:
            refuse([(("prefixes",), "the group is empty; list prefixes or domains")])
        folded = set(repeated(domain.lower() for domain in self.domains))
        if listed := sorted(d for d in self.domains if d.lower() in folded):
            message = f"{', '.join(listed)} name one host; host names ignore case"
            refuse([(("domains",), f"{message}, so list it once")])
        return self
