from dataclasses import replace
from ipaddress import IPv4Network
from uuid import UUID

import pytest
from compiler_examples import (
    ADDRESSES,
    GROUP,
    NEW,
    PREFIX,
    PROFILE,
    Example,
    claim_for,
    create_group,
    limited,
    load_reading,
    positioned,
)
from compiler_graphs import EMPTY, ORIGIN
from compiler_readings import TENANT
from pyvelo.config.compiler.baseline import Binding, BoundClaim
from pyvelo.config.compiler.claims import (
    Contains,
    Equals,
    ExactMembers,
    Excludes,
)
from pyvelo.config.compiler.graph import Relation
from pyvelo.config.compiler.keys import (
    Entity,
    External,
    Facet,
    Field,
    Key,
    Layer,
    Member,
    Slot,
    Variant,
)
from pyvelo.config.compiler.projection import project
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.values import Known
from pyvelo.core.identity import ProfileIdentity, ServiceGroupIdentity


@pytest.fixture
async def reading() -> Example:
    return await load_reading()


def test_unchanged_import_and_final_release_have_no_mutations(
    reading: Example,
) -> None:
    old = reading.base.previous[0]
    intent = replace(EMPTY, claims=(claim_for(ADDRESSES, old.predicate),))
    result = reconcile(intent, reading.graph, reading.base)
    assert not result.blocked
    assert result.goals == ()
    released = reconcile(EMPTY, reading.graph, reading.base)
    assert released.target.facts[ADDRESSES] == old.verified
    assert released.goals == ()
    assert released.ledger_edits.owners[0].after == ()


def test_group_only_change_reports_all_effective_users_and_preserves_rules(
    reading: Example,
) -> None:
    original = replace(reading.graph)
    claim = claim_for(ADDRESSES, ExactMembers((PREFIX,)))
    intent = replace(EMPTY, claims=(claim,))
    result = reconcile(intent, reading.graph, reading.base)
    assert not result.blocked, result.issues
    assert result.impact.consumers == frozenset({PROFILE, *reading.edges})
    assert result.goals == (BoundClaim(ADDRESSES, claim),)
    assert reading.source in result.protected
    assert result.target.facts[ADDRESSES] == Known(frozenset({PREFIX}))
    assert reading.graph == original
    assert not result.impact.added
    assert not result.impact.removed
    assert reconcile(intent, replace(reading.graph, coverage=()), reading.base).blocked


def test_rebinding_a_rule_tracks_both_targets_and_reprojects_its_consumers(
    reading: Example,
) -> None:
    new = create_group()
    intent = replace(
        new, claims=(*new.claims, claim_for(reading.source, Equals(NEW.key)))
    )
    result = reconcile(intent, reading.graph, reading.base)
    assert not result.blocked, result.issues
    assert result.ledger_edits.allocations == (NEW,)
    (rebind,) = result.impact.rebinds
    assert (rebind.source, rebind.before, rebind.after) == (
        reading.source,
        GROUP,
        NEW,
    )
    assert not result.target.incoming(GROUP)
    assert {r.role for r in result.target.incoming(NEW)} == {
        "association",
        "effective",
        "rule",
    }


def test_new_profile_rule_requires_construction_and_preserves_existing_rows(
    reading: Example,
) -> None:
    old_path = reading.source.path[:4]
    stored = Slot(PROFILE, Layer.PROFILE, old_path, Facet.ORDER)
    rule = Member("added")
    intent = positioned()
    assert reconcile(
        replace(intent, claims=intent.claims[:-1]), reading.graph, reading.base
    ).blocked
    assert reconcile(intent, reading.graph, reading.base).blocked

    assert reconcile(intent, limited(reading, 1), reading.base).blocked
    graph = limited(reading, 3)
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
        replace(s, owner=PROFILE)
        for s in reading.graph.collections[
            replace(stored, owner=reading.base.bindings[1].external)
        ]
    )
    assert result.impact.consumers.issuperset(reading.edges)


def test_removing_the_last_service_group_use_drops_its_association(
    reading: Example,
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
        replace(EMPTY, claims=(claim_for(membership, ExactMembers(())),)),
        graph,
        reading.base,
    )
    assert not result.blocked
    assert not result.target.incoming(group)
    assert result.goals


def test_cleanup_cannot_silently_override_new_intent(reading: Example) -> None:
    claim = claim_for(ADDRESSES, ExactMembers((PREFIX,)))
    cleanup = BoundClaim(
        ADDRESSES, claim_for(ADDRESSES, ExactMembers((IPv4Network("192.0.2.0/24"),)))
    )
    base = replace(reading.base, obligations=(cleanup,))
    result = reconcile(replace(EMPTY, claims=(claim,)), reading.graph, base)
    assert result.blocked
    assert not result.goals


def test_a_bound_edge_retains_the_same_effective_ports_after_a_group_change(
    reading: Example,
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
    intent = replace(EMPTY, claims=(claim_for(ADDRESSES, ExactMembers((PREFIX,))),))
    result = reconcile(intent, graph, base)
    for slot in original:
        if slot.owner == edge:
            assert (
                result.target.facts.get(replace(slot, owner=bound)) == graph.facts[slot]
            )


def test_ownership_moves_between_the_exact_set_and_its_retained_bits(
    reading: Example,
) -> None:
    old = reading.base.previous[0]
    assert isinstance(old.predicate, ExactMembers)
    bit = Contains(old.predicate.members[0])
    for previous, wanted in ((old.predicate, bit), (bit, old.predicate)):
        intent = replace(EMPTY, claims=(claim_for(ADDRESSES, wanted),))
        base = replace(reading.base, previous=(replace(old, predicate=previous),))
        result = reconcile(intent, reading.graph, base)
        assert not result.blocked
        assert not result.goals
        assert {(e.predicate, e.after) for e in result.ledger_edits.owners} == {
            (previous, ()),
            (wanted, (ORIGIN,)),
        }


def test_profile_uuid_is_pinned_across_consistent_readings(reading: Example) -> None:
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
    reading: Example,
) -> None:
    slot = replace(ADDRESSES, path=(Field("domains"),))
    stored = replace(slot, owner=reading.base.bindings[0].external)
    graph = replace(
        reading.graph,
        facts={
            **reading.graph.facts,
            stored: Known(frozenset({"MiXed.example", "keep.example"})),
        },
    )
    include = replace(EMPTY, claims=(claim_for(slot, Contains("mixed.example")),))
    assert not reconcile(include, graph, reading.base).goals
    exclude = replace(EMPTY, claims=(claim_for(slot, Excludes("mixed.example")),))
    result = reconcile(exclude, graph, reading.base)
    assert result.target.facts[slot] == Known(frozenset({"keep.example"}))
