from dataclasses import dataclass, replace
from ipaddress import IPv4Network
from typing import Final

from compiler_graphs import EMPTY, ORIGIN
from compiler_readings import TENANT, RecordedReader, consistent_reader
from pyvelo.config.compiler.baseline import Baseline, Binding, Previous
from pyvelo.config.compiler.claims import (
    Claim,
    Contains,
    Equals,
    ExactMembers,
    First,
    Predicate,
)
from pyvelo.config.compiler.compose import Intent, Lifecycle
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.keys import (
    Address,
    Entity,
    External,
    Facet,
    Field,
    Key,
    Layer,
    Member,
    Slot,
    Subject,
)
from pyvelo.config.compiler.observe import observe
from pyvelo.config.compiler.queries import inventory_needs
from pyvelo.config.compiler.resolver_view import resolver_view
from pyvelo.config.compiler.values import Known

GROUP: Final = Entity(TENANT, Key("AddressGroup", "shared"), 1)
NEW: Final = Entity(TENANT, Key("AddressGroup", "second"), 1)
PROFILE: Final = Entity(TENANT, Key("Profile", "consumer"), 1)
_SEGMENT: Final = Entity(TENANT, Key("Segment", "global"), 1)
ADDRESSES: Final = Slot(GROUP, Layer.ENTERPRISE, (Field("addresses"),), Facet.MEMBER)
PREFIX: Final = IPv4Network("203.0.113.0/24")


def claim_for(slot: Slot, predicate: Predicate) -> Claim:
    assert isinstance(slot.owner, Entity)
    return Claim(Address(slot.owner.key, slot.path, slot.facet), predicate, (ORIGIN,))


@dataclass(frozen=True)
class Example:
    graph: Graph
    base: Baseline
    source: Slot
    edges: frozenset[Subject]


async def load_reading(reader: RecordedReader | None = None) -> Example:
    reader = reader or consistent_reader()
    observed = await observe(reader, inventory_needs(TENANT))
    view = resolver_view(TENANT, observed.inventory, reader.client)
    graph = decode(observed, view)
    group = External(TENANT, view.address_groups.identities()[0])
    segment = External(TENANT, view.segments.identities()[0])
    source = next(r.source for r in graph.incoming(group) if r.role == "rule")
    profile = source.owner
    assert isinstance(profile, External)
    edges = frozenset(
        r.source.owner for r in graph.incoming(profile) if r.role == "assignment"
    )
    assert len(edges) == 2
    old = graph.facts[replace(ADDRESSES, owner=group)]
    assert isinstance(old, Known)
    assert isinstance(old.value, frozenset)
    entries = tuple(x for x in old.value if isinstance(x, IPv4Network))
    assert len(entries) == len(old.value)
    base = Baseline(
        TENANT,
        1,
        (
            Binding(GROUP, group),
            Binding(PROFILE, profile),
            Binding(_SEGMENT, segment),
        ),
        (Previous(ADDRESSES, ExactMembers(entries), old, origins=(ORIGIN,)),),
    )
    return Example(graph, base, replace(source, owner=PROFILE), edges)


def create_group(*, size: int = 1) -> Intent:
    claims: list[Claim] = []
    lifecycle: list[Lifecycle] = []
    for i in range(size):
        owner = (
            NEW if i == 0 else replace(NEW, key=replace(NEW.key, alias=f"extra-{i:03}"))
        )
        name = "Additional" if i == 0 else f"Additional {i}"
        root = Slot(owner, Layer.ENTERPRISE, (), Facet.EXISTS)
        label = replace(root, path=(Field("name"),), facet=Facet.VALUE)
        lifecycle.append(Lifecycle(owner.key, "present", (ORIGIN,)))
        claims.extend(
            (
                claim_for(root, Equals(value=True)),
                claim_for(label, Equals(name)),
                claim_for(replace(ADDRESSES, owner=owner), Contains(PREFIX)),
            )
        )
    return replace(EMPTY, lifecycle=tuple(lifecycle), claims=tuple(claims))


def positioned() -> Intent:
    new = create_group()
    order = Slot(
        PROFILE,
        Layer.PROFILE,
        facet=Facet.ORDER,
        path=(
            Field("segments"),
            Member("global"),
            Field("firewall"),
            Field("outbound"),
        ),
    )
    rule = Member("added")
    item = replace(order, path=(*order.path, rule), facet=Facet.VALUE)
    claims = (
        *new.claims,
        claim_for(
            replace(order, path=(Field("segments"),), facet=Facet.MEMBER),
            Contains(_SEGMENT.key),
        ),
        claim_for(replace(order, facet=Facet.MEMBER), Contains(rule)),
        claim_for(order, First(rule)),
        claim_for(
            replace(item, path=(*item.path, Field("name"))), Equals("Additional rule")
        ),
        claim_for(
            replace(item, path=(*item.path, Field("match"), Field("family"))),
            Equals("ipv4"),
        ),
        claim_for(
            replace(
                item,
                path=(
                    *item.path,
                    Field("match"),
                    Field("destination"),
                    Field("address_group"),
                ),
                facet=Facet.REFERENCE,
            ),
            Equals(NEW.key),
        ),
        claim_for(replace(item, path=(*item.path, Field("action"))), Equals("drop")),
    )
    return replace(new, claims=claims)


def limited(reading: Example, limit: int) -> Graph:
    limits = {
        Slot(edge, Layer.LOCAL, (Field("group_limit"),), Facet.VALUE): Known(limit)
        for edge in reading.edges
    }
    return replace(reading.graph, facts={**reading.graph.facts, **limits})
