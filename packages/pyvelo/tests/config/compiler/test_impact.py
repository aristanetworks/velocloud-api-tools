from dataclasses import dataclass, replace
from ipaddress import IPv4Network
from typing import Final

import pytest
from compiler_graphs import EMPTY, ORIGIN
from compiler_readings import TENANT, consistent_reader
from pyvelo.config.compiler.baseline import Baseline, Binding, BoundClaim, Previous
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
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.resolver_view import resolver_view
from pyvelo.config.compiler.values import Known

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
    result = reconcile(replace(new, claims=claims), reading.graph, reading.base)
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
