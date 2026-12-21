"""In-memory wire evidence and its scope."""

from dataclasses import dataclass, field
from hashlib import sha256
from json import dumps
from typing import Literal

from pyvelo.config.compiler.actions import Operation
from pyvelo.config.compiler.coverage import Coverage, Population, Unit
from pyvelo.config.compiler.issues import Issue, IssueCode
from pyvelo.config.compiler.keys import Subject
from pyvelo.config.compiler.operations import Publication
from pyvelo.config.compiler.resolver_view import Inventory, ResolverView
from pyvelo.core.identity import EdgeId, ProfileId
from pyvelo.core.json import Json


@dataclass(frozen=True, slots=True)
class Capabilities:
    """Verified visibility and expansion semantics on a particular release."""

    release: str
    visible: frozenset[Population] = frozenset()
    omitted_refs_empty: bool = False
    optional_edge_qos: bool = False
    null_firewall_refs_empty: bool = False
    variants: frozenset[Publication] = frozenset()
    authorized: frozenset[Operation] = frozenset()
    conditional_version: bool = False
    transforms: frozenset[Literal["network", "rule_id", "ref_id"]] = frozenset()
    ordinary: frozenset[tuple[str, str]] = frozenset()


@dataclass(frozen=True, slots=True)
class PageBatch:
    """One request, including incomplete pages and their limitations."""

    rows: tuple[dict[str, Json], ...] = field(repr=False)
    coverage: Coverage
    issues: tuple[Issue, ...] = ()
    page_sizes: tuple[int, ...] = ()


@dataclass(frozen=True, slots=True)
class Module:
    """The stored layer and its unmodified module envelope."""

    owner: ProfileId | EdgeId
    unit: Unit
    row: dict[str, Json] = field(repr=False)
    coverage: Coverage


@dataclass(frozen=True, slots=True)
class Witness:
    """Content including association identities and list order."""

    unit: Unit
    revision: str


@dataclass(frozen=True, slots=True)
class Reading:
    """One bounded interval of observation, including unmet requirements."""

    revision: int
    capabilities: Capabilities
    inventory: Inventory
    envelopes: tuple[PageBatch, ...]
    modules: tuple[Module, ...]
    coverage: tuple[Coverage, ...]
    witnesses: tuple[Witness, ...]
    issues: tuple[Issue, ...]
    attempts: int
    identities: ResolverView | None = field(default=None, repr=False, compare=False)
    group_limits: tuple[tuple[Subject, int], ...] = ()

    @property
    def coverage_complete(self) -> bool:
        """Whether every requested population was established."""
        return bool(self.coverage) and not any(issue.blocking for issue in self.issues)


def fingerprint(*rows: dict[str, Json]) -> str:
    """Ignore listing order while preserving nested order and scalar types."""
    values = sorted(dumps(row, sort_keys=True, allow_nan=False) for row in rows)
    return sha256("\n".join(values).encode()).hexdigest()


def limitation(code: IssueCode) -> Issue:
    """A read limitation independent of any authored address."""
    return Issue(code, (), (), ())
