"""Join typed object-group identities independently for each source occurrence."""

from uuid import UUID

from pyvelo.config.compiler.actions import Bind
from pyvelo.config.compiler.graph import Domain, Graph, Unresolved
from pyvelo.config.compiler.keys import (
    Entity,
    External,
    Facet,
    Field,
    Layer,
    Slot,
    Subject,
)
from pyvelo.config.compiler.resolver_view import ResolverView
from pyvelo.config.compiler.values import Fact, Known
from pyvelo.core.identity import (
    AddressGroupId,
    AddressGroupLogicalId,
    ResolutionError,
    ServiceGroupId,
    ServiceGroupLogicalId,
)
from pyvelo.core.json import Json, whole


def logical_id(value: Json) -> UUID | None:
    """Malformed tokens are unresolved evidence."""
    if isinstance(value, str):
        try:
            return UUID(value)
        except ValueError:
            return None
    return None


def group(
    view: ResolverView, domain: Domain, token: Json, *, association: bool
) -> External | Unresolved:
    """Rule tokens are UUIDs, association targets are object IDs."""
    key = whole(token) if association else logical_id(token)
    try:
        if domain == "address_groups":
            if isinstance(key, UUID):
                return External(
                    view.tenant,
                    view.address_groups.lookup_key(AddressGroupLogicalId(key)),
                )
            if key is not None:
                return External(
                    view.tenant, view.address_groups.lookup_key(AddressGroupId(key))
                )
        elif isinstance(key, UUID):
            return External(
                view.tenant, view.service_groups.lookup_key(ServiceGroupLogicalId(key))
            )
        elif key is not None:
            return External(
                view.tenant, view.service_groups.lookup_key(ServiceGroupId(key))
            )
    except ResolutionError:
        return Unresolved(domain, key)
    return Unresolved(domain, None)


def group_valid(graph: Graph, owner: Entity) -> bool:
    """Require a complete, nonempty address group after applying partial changes."""
    name = graph.facts.get(Slot(owner, Layer.ENTERPRISE, (Field("name"),), Facet.VALUE))
    if not isinstance(name, Known) or not isinstance(name.value, str):
        return False
    entries = []
    for symbol in (Field("addresses"), Field("domains")):
        value = graph.facts.get(Slot(owner, Layer.ENTERPRISE, (symbol,), Facet.MEMBER))
        if not isinstance(value, Known) or not isinstance(value.value, frozenset):
            return False
        entries.extend(value.value)
    return bool(entries)


def _usage(graph: Graph, edge: Subject) -> int:
    return len({r.target for r in graph.outgoing(edge) if r.role == "effective"})


def within_budget(before: Graph, after: Graph, consumers: frozenset[Subject]) -> bool:
    """An increase needs the configured cap across local and inherited group uses."""
    for owner in consumers:
        count = _usage(after, owner)
        if count <= _usage(before, owner):
            continue
        cap = before.facts.get(
            Slot(owner, Layer.LOCAL, (Field("group_limit"),), Facet.VALUE)
        )
        if (
            not isinstance(cap, Known)
            or type(cap.value) is not int
            or count > cap.value
        ):
            return False
    return True


def canonical_domains(slot: Slot, fact: Fact) -> Fact:
    """Match host names case-insensitively while preserving other memberships."""
    if (
        slot.path != (Field("domains"),)
        or not isinstance(fact, Known)
        or not isinstance(fact.value, frozenset)
    ):
        return fact
    return Known(frozenset(v.lower() if isinstance(v, str) else v for v in fact.value))


def identity_outputs(entity: Entity) -> tuple[Bind, Bind]:
    """Both association and rule identities require independent verification."""
    return Bind(entity, "numeric_id"), Bind(entity, "logical_id")


def group_settings(graph: Graph, owner: Entity) -> tuple[Slot, ...]:
    """Every stored component participates in a whole group edit."""
    return tuple(
        s for s in graph.facts if s.owner == owner and s.layer == Layer.ENTERPRISE
    )
