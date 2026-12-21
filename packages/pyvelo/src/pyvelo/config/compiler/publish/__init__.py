"""Phase-local request preparation and independent readback."""

from dataclasses import dataclass, field
from typing import Literal

from pyvelo.config.compiler.baseline import Binding
from pyvelo.config.compiler.keys import Entity
from pyvelo.config.compiler.resolver_view import ResolverView
from pyvelo.core.identity import AddressGroupId, AddressGroupIdentity, ResolutionError
from pyvelo.resolvers.inventory import continuity


@dataclass(frozen=True, slots=True)
class NoChange[T]:
    """A skipped request with remaining verification obligations."""

    expected: T = field(repr=False)


@dataclass(frozen=True, slots=True)
class Hold:
    """Why no request can be prepared."""

    code: Literal[
        "coverage",
        "unbound",
        "association",
        "unsupported",
        "stale",
        "invalid",
        "version",
    ]


@dataclass(frozen=True, slots=True, repr=False)
class Output:
    """A resolved identity verified by an earlier occurrence."""

    ordinal: int
    binding: Binding


@dataclass(frozen=True, slots=True, repr=False)
class VerifiedBindings:
    """Pinned generations and independently read outputs in the current inventory."""

    view: ResolverView
    existing: tuple[Binding, ...]
    outputs: tuple[Output, ...] = ()

    @property
    def bindings(self) -> tuple[Binding, ...]:
        """Combine generation pins without resolving by display label."""
        return (*self.existing, *(o.binding for o in self.outputs))

    def address(self, entity: Entity) -> AddressGroupIdentity | None:
        """Require the same numeric and logical keys in the current reading."""
        pins = [b.external for b in self.bindings if b.entity == entity]
        if (
            len(pins) != 1
            or entity.key.kind != "AddressGroup"
            or entity.tenant != self.view.tenant
            or pins[0].tenant != entity.tenant
        ):
            return None
        identity = pins[0].resolver_identity
        if not isinstance(identity, AddressGroupIdentity):
            return None
        try:
            found = self.view.address_groups.lookup_key(AddressGroupId(identity.id))
        except ResolutionError:
            return None
        return found if continuity(identity, found) == "same" else None
