"""Immutable, tenant-scoped inputs to a three-way comparison."""

from dataclasses import dataclass

from pyvelo.config.compiler.claims import Claim, Predicate
from pyvelo.config.compiler.issues import Origin
from pyvelo.config.compiler.keys import Entity, External, Path, Slot, Tenant
from pyvelo.config.compiler.values import Absent, Known


@dataclass(frozen=True, slots=True)
class Binding:
    """The native identity pinned for one generation."""

    entity: Entity
    external: External
    custody: bool = False


@dataclass(frozen=True, slots=True)
class ChildBinding:
    """A reviewed scoped key and its path in the stored layer."""

    entity: Entity
    authored: Path
    stored: Path


@dataclass(frozen=True, slots=True)
class Previous:
    """A verified predicate, its complete witness and its contributors."""

    slot: Slot
    predicate: Predicate
    verified: Known | Absent
    revision: int = 2
    origins: tuple[Origin, ...] = ()


@dataclass(frozen=True, slots=True)
class BoundClaim:
    """A requirement at its resolved storage location."""

    slot: Slot
    claim: Claim


@dataclass(frozen=True, slots=True)
class Baseline:
    """Verified bindings, ownership and pending work for one tenant revision."""

    tenant: Tenant
    revision: int
    bindings: tuple[Binding, ...] = ()
    previous: tuple[Previous, ...] = ()
    owners: tuple[Slot, ...] = ()
    progress: tuple[Previous, ...] = ()
    obligations: tuple[BoundClaim, ...] = ()
    pending: tuple[Entity, ...] = ()
    tombstones: tuple[Entity, ...] = ()
    reviewed: tuple[Binding, ...] = ()
    children: tuple[ChildBinding, ...] = ()
