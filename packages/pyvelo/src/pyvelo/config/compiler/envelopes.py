"""In-memory wire evidence and its scope."""

from collections import Counter
from dataclasses import dataclass, field, replace
from hashlib import sha256
from ipaddress import IPv4Network
from json import dumps
from typing import Literal

from pyvelo.config.bindings.address_group_put import entry_key, new_entry, opaque_entry
from pyvelo.config.bindings.desired import PutError
from pyvelo.config.compiler.actions import Operation
from pyvelo.config.compiler.coverage import Coverage, Population, ReadScope, Unit
from pyvelo.config.compiler.issues import Issue, IssueCode
from pyvelo.config.compiler.keys import External, Subject
from pyvelo.config.compiler.operations import Publication
from pyvelo.config.compiler.resolver_view import Inventory, ResolverView
from pyvelo.core.identity import AddressGroupId, EdgeId, EdgeIdentity, ProfileId
from pyvelo.core.json import Json, dig, is_dict, is_list, whole


@dataclass(frozen=True, slots=True)
class Capabilities:
    """Verified visibility and expansion semantics on a particular release."""

    release: str
    visible: frozenset[Population] = frozenset()
    omitted_refs_empty: bool = False
    optional_edge_qos: bool = False
    optional_edge_firewall: bool = False
    null_firewall_refs_empty: bool = False
    variants: frozenset[Publication] = frozenset()
    authorized: frozenset[Operation] = frozenset()
    conditional_version: bool = False
    transforms: frozenset[Literal["network", "rule_id", "ref_id"]] = frozenset()
    ordinary: frozenset[tuple[str, str]] = frozenset()

    def refs_known(self, row: dict[str, Json]) -> bool:
        """Distinguish a proven empty response from a missing expansion."""
        if "refs" not in row:
            return self.omitted_refs_empty
        return is_dict(row["refs"]) or (
            row["refs"] is None
            and row.get("name") == "firewall"
            and self.null_firewall_refs_empty
        )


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


@dataclass(frozen=True, slots=True, repr=False)
class EntryWitness:
    """A member and its exact and network-normalized preservation evidence."""

    key: IPv4Network | str
    original: str
    normalized: str
    opaque: bool

    @classmethod
    def capture(cls, entry: Json) -> "EntryWitness":
        """Preserve domain spelling and all non-address attributes."""
        if not is_dict(entry):
            raise PutError("Invalid group row")
        key = entry_key(entry)
        original = fingerprint(entry)
        normalized = (
            original if isinstance(key, str) else fingerprint(entry | new_entry(key))
        )
        return cls(key, original, normalized, opaque_entry(entry, key))

    def digest(self, *, network: bool) -> str:
        """Apply only an authorized network transformation."""
        return self.normalized if network else self.original


def entry_witnesses(data: Json) -> tuple[EntryWitness, ...] | None:
    """Keep order and multiplicity, treating unreadable membership as unknown."""
    if not is_list(data):
        return None
    try:
        return tuple(EntryWitness.capture(entry) for entry in data)
    except PutError:
        return None


def same_entries(
    left: tuple[EntryWitness, ...] | None,
    right: tuple[EntryWitness, ...] | None,
    *,
    network: bool,
) -> bool:
    """Compare ordered evidence without treating an unavailable value as empty."""
    if left is None or right is None:
        raise PutError("Unreadable group contents")
    return tuple(e.digest(network=network) for e in left) == tuple(
        e.digest(network=network) for e in right
    )


@dataclass(frozen=True, slots=True)
class GroupWitness:
    """The entire row and the part a membership or name edit must retain."""

    key: AddressGroupId
    revision: str
    protected: str
    entries: tuple[EntryWitness, ...] | None

    @classmethod
    def capture(cls, key: AddressGroupId, row: dict[str, Json]) -> "GroupWitness":
        """Separate group membership and server save markers from protected fields."""
        editable = {"name", "data", "version", "modified"}
        return cls(
            key,
            fingerprint(row),
            fingerprint({k: v for k, v in row.items() if k not in editable}),
            entry_witnesses(row.get("data")),
        )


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
    scope: ReadScope | None = None

    def restrict(self, scope: ReadScope | None) -> "Reading":
        """Retain exactly the selected layers without issuing new certificates."""
        if self.scope is not None and (
            scope is None or not scope.profiles <= self.scope.profiles
        ):
            raise ValueError("Incompatible reading")
        if scope is None:
            return self
        edges = assigned(self.inventory.rows("edges"), scope)
        owners = {*edges, *scope.profiles}
        modules = tuple(m for m in self.modules if m.owner in owners)
        units = {m.unit for m in modules}
        return replace(
            self,
            scope=scope,
            modules=modules,
            witnesses=tuple(w for w in self.witnesses if w.unit in units),
            coverage=tuple(
                c
                for c in self.coverage
                if scope.needs(c.need)
                and (
                    c.need.population not in ("modules", "stacks")
                    or c.need.parent in owners
                )
            ),
            group_limits=tuple(
                (s, n)
                for s, n in self.group_limits
                if isinstance(s, External)
                and isinstance(s.resolver_identity, EdgeIdentity)
                and EdgeId(s.resolver_identity.id) in edges
            ),
        )

    @property
    def group_witnesses(self) -> frozenset[GroupWitness]:
        """Separate protected object fields from membership and save markers."""
        return frozenset(
            GroupWitness.capture(AddressGroupId(number), row)
            for row in self.inventory.rows("address_groups")
            if (number := whole(row.get("id"))) is not None
        )

    @property
    def witnesses_match(self) -> bool:
        """Reject an envelope changed since the immutable evidence was collected."""
        return self.witnesses == tuple(module_witness(m) for m in self.modules) and all(
            listing.coverage.revision == fingerprint(*listing.rows)
            for listing in self.inventory.listings
        )

    @property
    def coverage_complete(self) -> bool:
        """Whether every requested population was established."""
        return bool(self.coverage) and not any(issue.blocking for issue in self.issues)


def assigned(rows: tuple[dict[str, Json], ...], scope: ReadScope) -> frozenset[EdgeId]:
    """An unreadable parent could conceal a consumer of the selected policy."""
    if not scope.profiles:
        return frozenset()
    edges: set[EdgeId] = set()
    for row in rows:
        owner = whole(dig(row, "configuration", "enterprise", "id"))
        number = whole(row.get("id"))
        if not owner or owner < 0 or not number or number < 0:
            raise ValueError("Unresolved assignment")
        if ProfileId(owner) in scope.profiles:
            edges.add(EdgeId(number))
    return frozenset(edges)


def fingerprint(*rows: dict[str, Json]) -> str:
    """Ignore listing order while preserving nested order and scalar types."""
    values = sorted(dumps(row, sort_keys=True, allow_nan=False) for row in rows)
    return sha256("\n".join(values).encode()).hexdigest()


def limitation(code: IssueCode) -> Issue:
    """A read limitation independent of any authored address."""
    return Issue(code, (), (), ())


def association_ids(refs: dict[str, Json], *, churn: bool) -> Counter[str]:
    """Keep multiplicity and typed owner keys without copying target data."""
    result: Counter[str] = Counter()
    for family, value in refs.items():
        for row in value if is_list(value) else [value]:
            if not is_dict(row) or row.get("ref") != family:
                raise ValueError("Invalid association")
            keys = (
                "configurationId",
                "moduleId",
                "ref",
                "segmentObjectId",
                "segmentLogicalId",
                "enterpriseObjectId",
                "type",
                "logicalId",
            )
            if not churn:
                keys = (*keys, "id")
            result[fingerprint({key: row[key] for key in keys if key in row})] += 1
    return result


def module_witness(module: Module) -> Witness:
    """Pin the stored unit separately from related object copies and receipt IDs."""
    row = module.row
    selected = {
        key: row[key]
        for key in (
            "id",
            "configurationId",
            "name",
            "type",
            "schemaVersion",
            "version",
            "data",
        )
        if key in row
    }
    refs = row.get("refs")
    if is_dict(refs):
        try:
            selected["refs"] = [*sorted(association_ids(refs, churn=True).elements())]
        except ValueError:
            selected["refs"] = refs
    elif "refs" in row:
        selected["refs"] = None
    return Witness(module.unit, fingerprint(selected))
