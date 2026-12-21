"""Internal operation index built from unbound declarations."""

import inspect
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from functools import cache
from types import MappingProxyType
from typing import Literal

from pyvelo.client.attributes import HELPER_ATTRIBUTES, OperationAttributes
from pyvelo.client.endpoints import Declared, SearchCall
from pyvelo.client.protocol import VcoClientProtocol, group_types
from pyvelo.client.schemas.search import search_method
from pyvelo.core.versions import EVERY_VERSION, Availability, VcoVersionError

type Transport = Literal["portal", "search"]


@dataclass(frozen=True, slots=True, kw_only=True)
class Operation:
    """One qualified name, the VCO method it sends and what that does."""

    name: str
    method: str | None
    """The VCO method; None for a helper, which sends declared operations."""
    attributes: OperationAttributes
    availability: Availability | None
    """The VCO versions with the method; None for a helper."""
    transport: Transport | None
    """How the method is sent; None for a helper."""


def _validate(operations: Iterable[Operation]) -> None:
    """Reject conflicting facts about a single VCO method."""
    seen: dict[str, Operation] = {}
    for op in operations:
        if op.method is None:
            continue
        old = seen.setdefault(op.method, op)
        if old.availability != op.availability:
            raise VcoVersionError(f"operations sending {op.method} differ in versions")
        if old.attributes.effect != op.attributes.effect:
            raise ValueError(f"operations sending {op.method} disagree on effect")


def _members(prefix: str, group: type) -> Iterable[Operation]:
    for name, value in vars(group).items():
        qualified = prefix + name
        if isinstance(value, Declared):
            yield Operation(
                name=qualified,
                method=value.method,
                attributes=value.attributes,
                availability=value.availability,
                transport="portal",
            )
        elif isinstance(value, SearchCall):
            yield Operation(
                name=qualified,
                method=search_method(value.resource),
                attributes=value.attributes,
                availability=EVERY_VERSION,
                transport="search",
            )
        elif inspect.isfunction(value):
            attributes: object = vars(value).get(HELPER_ATTRIBUTES)
            if isinstance(attributes, OperationAttributes):
                yield Operation(
                    name=qualified,
                    method=None,
                    attributes=attributes,
                    availability=None,
                    transport=None,
                )
            elif prefix and not name.startswith("_"):
                raise ValueError(f"missing operation attributes for {qualified}")


@cache
def catalog() -> Mapping[str, Operation]:
    """Index all public and private operations without constructing a client."""
    entries = {op.name: op for op in _members("", VcoClientProtocol)}
    for name, group in group_types():
        entries.update((op.name, op) for op in _members(name + ".", group))
    _validate(entries.values())
    return MappingProxyType(entries)
