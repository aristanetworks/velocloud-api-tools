"""A named group of IPv4 prefixes and domains that rules can match."""

import re
from collections import Counter
from ipaddress import IPv4Network
from typing import Annotated, Final, Literal, Self

from pydantic import AfterValidator, model_validator

from pyvelo.config.model.common import (
    Name,
    RenamedFrom,
    SortedSet,
    UserModel,
    refuse,
)

_LABEL: Final = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?")


def _host_name(value: str) -> str:
    labels = value.split(".")
    if "." not in value or not all(_LABEL.fullmatch(label) for label in labels):
        raise ValueError(
            f"{value!r} is no host name; write two or more labels of letters,"
            " digits and inner hyphens joined by dots, such as login.example.com"
        )
    if labels[-1].isdigit():
        raise ValueError(f"{value!r} is an address; list it under prefixes")
    return value


type Domain = Annotated[str, AfterValidator(_host_name)]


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
    """IPv4 prefixes such as 10.99.0.0/16; a read clears host bits, lists each once."""
    domains: SortedSet[Domain] = ()
    """Host names in the group, such as login.example.com; case kept, no wildcards."""

    @model_validator(mode="after")
    def _not_empty(self) -> Self:
        if not self.prefixes and not self.domains:
            refuse([(("prefixes",), "the group is empty; list prefixes or domains")])
        folded = Counter(domain.lower() for domain in self.domains)
        if repeated := sorted(d for d in self.domains if folded[d.lower()] > 1):
            message = f"{', '.join(repeated)} name one host; host names ignore case"
            refuse([(("domains",), f"{message}, so list it once")])
        return self
