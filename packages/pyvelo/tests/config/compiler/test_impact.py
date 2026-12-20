from dataclasses import dataclass, replace
from ipaddress import IPv4Network
from typing import Final
from uuid import UUID

import pytest
from compiler_graphs import EMPTY, ORIGIN
from compiler_readings import TENANT, consistent_reader
from pyvelo.config.compiler.baseline import Baseline, Binding, BoundClaim, Previous
from pyvelo.config.compiler.claims import (
    Claim,
    Contains,
    Equals,
    ExactMembers,
    Excludes,
    First,
    Predicate,
)
from pyvelo.config.compiler.compose import Intent, Lifecycle
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.graph import Graph, Relation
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
    Variant,
)
from pyvelo.config.compiler.observe import observe
from pyvelo.config.compiler.projection import project
from pyvelo.config.compiler.queries import inventory_needs
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.resolver_view import resolver_view
from pyvelo.config.compiler.values import Known
from pyvelo.core.identity import ProfileIdentity, ServiceGroupIdentity

_GROUP: Final = Entity(TENANT, Key("AddressGroup", "shared"), 1)
_NEW: Final = Entity(TENANT, Key("AddressGroup", "second"), 1)
_PROFILE: Final = Entity(TENANT, Key("Profile", "consumer"), 1)
_SEGMENT: Final = Entity(TENANT, Key("Segment", "global"), 1)
_ADDRESSES: Final = Slot(_GROUP, Layer.ENTERPRISE, (Field("addresses"),), Facet.MEMBER)
_PREFIX: Final = IPv4Network("203.0.113.0/24")


def _claim(slot: Slot, predicate: Predicate) -> Claim:
    assert isinstance(slot.owner, Entity)
    return Claim(Address(slot.owner.key, slot.path, slot.facet), predicate, (ORIGIN,))


@dataclass(frozen=True)
class _Reading:
    graph: Graph
    base: Baseline
    source: Slot
    edges: frozenset[Subject]


@pytest.fixture
async def reading() -> _Reading:
    reader = consistent_reader()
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
    old = graph.facts[replace(_ADDRESSES, owner=group)]
    assert isinstance(old, Known)
    assert isinstance(old.value, frozenset)
    entries = tuple(x for x in old.value if isinstance(x, IPv4Network))
    assert len(entries) == len(old.value)
    base = Baseline(
        TENANT,
        1,
        (
            Binding(_GROUP, group),
            Binding(_PROFILE, profile),
            Binding(_SEGMENT, segment),
        ),
        (Previous(_ADDRESSES, ExactMembers(entries), old, origins=(ORIGIN,)),),
    )
    return _Reading(graph, base, replace(source, owner=_PROFILE), edges)


def test_unchanged_import_and_final_release_have_no_mutations(
    reading: _Reading,
) -> None:
    old = reading.base.previous[0]
    intent = replace(EMPTY, claims=(_claim(_ADDRESSES, old.predicate),))
    result = reconcile(intent, reading.graph, reading.base)
    assert not result.blocked
    assert result.goals == ()
    released = reconcile(EMPTY, reading.graph, reading.base)
    assert released.target.facts[_ADDRESSES] == old.verified
    assert released.goals == ()
    assert released.ledger_edits.owners[0].after == ()


def test_group_only_change_reports_all_effective_users_and_preserves_rules(
    reading: _Reading,
) -> None:
    original = replace(reading.graph)
    claim = _claim(_ADDRESSES, ExactMembers((_PREFIX,)))
    intent = replace(EMPTY, claims=(claim,))
    result = reconcile(intent, reading.graph, reading.base)
    assert not result.blocked, result.issues
    assert result.impact.consumers == frozenset({_PROFILE, *reading.edges})
    assert result.goals == (BoundClaim(_ADDRESSES, claim),)
    assert reading.source in result.protected
    assert result.target.facts[_ADDRESSES] == Known(frozenset({_PREFIX}))
    assert reading.graph == original
    assert not result.impact.added
    assert not result.impact.removed
    assert reconcile(intent, replace(reading.graph, coverage=()), reading.base).blocked


def _create() -> Intent:
    root = Slot(_NEW, Layer.ENTERPRISE, (), Facet.EXISTS)
    return replace(
        EMPTY,
        lifecycle=(Lifecycle(_NEW.key, "present", (ORIGIN,)),),
        claims=(
            _claim(root, Equals(value=True)),
            _claim(
                replace(root, path=(Field("name"),), facet=Facet.VALUE),
                Equals("Additional"),
            ),
            _claim(replace(_ADDRESSES, owner=_NEW), Contains(_PREFIX)),
        ),
    )


def test_rebinding_a_rule_tracks_both_targets_and_reprojects_its_consumers(
    reading: _Reading,
) -> None:
    new = _create()
    intent = replace(
        new, claims=(*new.claims, _claim(reading.source, Equals(_NEW.key)))
    )
    result = reconcile(intent, reading.graph, reading.base)
    assert not result.blocked, result.issues
    assert result.ledger_edits.allocations == (_NEW,)
    (rebind,) = result.impact.rebinds
    assert (rebind.source, rebind.before, rebind.after) == (
        reading.source,
        _GROUP,
        _NEW,
    )
    assert not result.target.incoming(_GROUP)
    assert {r.role for r in result.target.incoming(_NEW)} == {
        "association",
        "effective",
        "rule",
    }


def test_new_profile_rule_requires_construction_and_preserves_existing_rows(
    reading: _Reading,
) -> None:
    new = _create()
    old_path = reading.source.path[:4]
    stored = Slot(_PROFILE, Layer.PROFILE, old_path, Facet.ORDER)
    order = replace(
        stored,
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
        _claim(
            replace(order, path=(Field("segments"),), facet=Facet.MEMBER),
            Contains(_SEGMENT.key),
        ),
        _claim(replace(order, facet=Facet.MEMBER), Contains(rule)),
        _claim(order, First(rule)),
        _claim(
            replace(item, path=(*item.path, Field("name"))), Equals("Additional rule")
        ),
        _claim(
            replace(item, path=(*item.path, Field("match"), Field("family"))),
            Equals("ipv4"),
        ),
        _claim(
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
            Equals(_NEW.key),
        ),
        _claim(replace(item, path=(*item.path, Field("action"))), Equals("drop")),
    )
    assert reconcile(
        replace(new, claims=claims[:-1]), reading.graph, reading.base
    ).blocked
    intent = replace(new, claims=claims)
    assert reconcile(intent, reading.graph, reading.base).blocked

    def limited(limit: int) -> Graph:
        limits = {
            Slot(edge, Layer.LOCAL, (Field("group_limit"),), Facet.VALUE): Known(limit)
            for edge in reading.edges
        }
        return replace(reading.graph, facts={**reading.graph.facts, **limits})

    assert reconcile(intent, limited(1), reading.base).blocked
    graph = limited(3)
    existing = next(
        s
        for s in graph.facts
        if s.owner == reading.base.bindings[1].external
        and s.path[:4] == old_path
        and s.path[-1] == Field("name")
    )
    collision = replace(
        graph, facts={**graph.facts, existing: Known("Additional rule")}
    )
    assert reconcile(intent, collision, reading.base).blocked
    result = reconcile(intent, graph, reading.base)
    assert not result.blocked, result.issues
    rows = result.target.collections[stored]
    assert rows[0].path[-1] == rule
    assert rows[1:] == tuple(
        replace(s, owner=_PROFILE)
        for s in reading.graph.collections[
            replace(stored, owner=reading.base.bindings[1].external)
        ]
    )
    assert result.impact.consumers.issuperset(reading.edges)


def test_removing_the_last_service_group_use_drops_its_association(
    reading: _Reading,
) -> None:
    group = External(TENANT, ServiceGroupIdentity("Other", 101, UUID(int=201)))
    profile = reading.base.bindings[1].external
    source = replace(
        reading.source,
        owner=profile,
        path=(*reading.source.path[:-1], Field("service_group")),
    )
    association = replace(
        source,
        path=(
            Field("firewall"),
            Field("associations"),
            Variant("service_groups"),
            Member("101"),
        ),
    )
    graph = replace(
        reading.graph,
        facts={
            **reading.graph.facts,
            Slot(group, Layer.ENTERPRISE, (), Facet.EXISTS): Known(value=True),
            source: Known(group),
            association: Known(group),
        },
        relations=(
            *reading.graph.relations,
            Relation(source, "rule", group, ()),
            Relation(association, "association", group, ()),
        ),
    )
    membership = replace(
        reading.source,
        path=(Field("segments"), Member("global"), *source.path[2:4]),
        facet=Facet.MEMBER,
    )
    result = reconcile(
        replace(EMPTY, claims=(_claim(membership, ExactMembers(())),)),
        graph,
        reading.base,
    )
    assert not result.blocked
    assert not result.target.incoming(group)
    assert result.goals


def test_cleanup_cannot_silently_override_new_intent(reading: _Reading) -> None:
    claim = _claim(_ADDRESSES, ExactMembers((_PREFIX,)))
    cleanup = BoundClaim(
        _ADDRESSES, _claim(_ADDRESSES, ExactMembers((IPv4Network("192.0.2.0/24"),)))
    )
    base = replace(reading.base, obligations=(cleanup,))
    result = reconcile(replace(EMPTY, claims=(claim,)), reading.graph, base)
    assert result.blocked
    assert not result.goals


def test_a_bound_edge_retains_the_same_effective_ports_after_a_group_change(
    reading: _Reading,
) -> None:
    graph = project(reading.graph, reading.edges)
    original = {
        s
        for s in graph.facts
        if s.owner in reading.edges
        and s.layer == Layer.EFFECTIVE
        and Field("ports") in s.path
    }
    assert original
    edge = next(s.owner for s in original)
    assert isinstance(edge, External)
    bound = Entity(TENANT, Key("Edge", "local"), 1)
    base = replace(
        reading.base, bindings=(*reading.base.bindings, Binding(bound, edge))
    )
    intent = replace(EMPTY, claims=(_claim(_ADDRESSES, ExactMembers((_PREFIX,))),))
    result = reconcile(intent, graph, base)
    for slot in original:
        if slot.owner == edge:
            assert (
                result.target.facts.get(replace(slot, owner=bound)) == graph.facts[slot]
            )


def test_ownership_moves_between_the_exact_set_and_its_retained_bits(
    reading: _Reading,
) -> None:
    old = reading.base.previous[0]
    assert isinstance(old.predicate, ExactMembers)
    bit = Contains(old.predicate.members[0])
    for previous, wanted in ((old.predicate, bit), (bit, old.predicate)):
        intent = replace(EMPTY, claims=(_claim(_ADDRESSES, wanted),))
        base = replace(reading.base, previous=(replace(old, predicate=previous),))
        result = reconcile(intent, reading.graph, base)
        assert not result.blocked
        assert not result.goals
        assert {(e.predicate, e.after) for e in result.ledger_edits.owners} == {
            (previous, ()),
            (wanted, (ORIGIN,)),
        }


def test_profile_uuid_is_pinned_across_consistent_readings(reading: _Reading) -> None:
    group, profile, segment = reading.base.bindings
    identity = profile.external.resolver_identity
    assert isinstance(identity, ProfileIdentity)
    assert identity.logical_id is not None
    old = replace(
        profile, external=External(TENANT, replace(identity, logical_id=UUID(int=100)))
    )
    base = replace(reading.base, bindings=(group, old, segment))
    result = reconcile(EMPTY, reading.graph, base)
    assert result.blocked
    assert "replaced" in {i.code for i in result.issues}


def test_group_domain_membership_ignores_case_without_altering_other_entries(
    reading: _Reading,
) -> None:
    slot = replace(_ADDRESSES, path=(Field("domains"),))
    stored = replace(slot, owner=reading.base.bindings[0].external)
    graph = replace(
        reading.graph,
        facts={
            **reading.graph.facts,
            stored: Known(frozenset({"MiXed.example", "keep.example"})),
        },
    )
    include = replace(EMPTY, claims=(_claim(slot, Contains("mixed.example")),))
    assert not reconcile(include, graph, reading.base).goals
    exclude = replace(EMPTY, claims=(_claim(slot, Excludes("mixed.example")),))
    result = reconcile(exclude, graph, reading.base)
    assert result.target.facts[slot] == Known(frozenset({"keep.example"}))
