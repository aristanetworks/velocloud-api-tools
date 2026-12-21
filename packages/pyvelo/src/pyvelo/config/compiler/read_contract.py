"""Typed inputs and hooks for observation without publication dependencies."""

from collections.abc import Callable
from dataclasses import dataclass, field

from pyvelo.config.compiler.coverage import (
    Attribute,
    Coverage,
    Family,
    Need,
    Population,
)
from pyvelo.config.compiler.envelopes import Module
from pyvelo.config.compiler.graph import Composition, Observations
from pyvelo.config.compiler.keys import External, Kind, Layer, Tenant
from pyvelo.config.compiler.resolver_view import Identity, ResolverView
from pyvelo.core.json import Json


@dataclass(frozen=True, slots=True)
class InventoryRow:
    """A resolved row of one observed population."""

    view: ResolverView
    owner: External
    coverage: Coverage
    number: int
    row: dict[str, Json] = field(repr=False)


type ReadRow = Callable[[Observations, InventoryRow], None]
type ReadModule = Callable[[Observations, ResolverView, External, Layer, Module], None]
type Project = Callable[[Composition], None]


@dataclass(frozen=True, slots=True)
class InventoryReader:
    """Identity, required fields and optional additional facts for one population."""

    kind: Kind | None
    population: Population
    layer: Layer
    identity: type[Identity]
    lookup: Callable[[ResolverView, int], Identity]
    fields: frozenset[Attribute] = frozenset({"identity"})
    read: ReadRow | None = None
    proof_families: frozenset[Family] = frozenset()


@dataclass(frozen=True, slots=True)
class ReadFeature:
    """Contribute queries, stored observations and derived facts to a reading."""

    inventory: tuple[InventoryReader, ...] = ()
    additional: Callable[[Tenant], tuple[Need, ...]] | None = None
    families: frozenset[Family] = frozenset()
    module: ReadModule | None = None
    scan: ReadModule | None = None
    project: Project | None = None
