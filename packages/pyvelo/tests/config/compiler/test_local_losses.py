from dataclasses import replace
from hashlib import sha256
from ipaddress import IPv4Interface
from json import dumps
from pathlib import PurePosixPath
from typing import Final
from uuid import UUID

import pytest
from compiler_graphs import EMPTY, ORIGIN, covered
from compiler_readings import TENANT
from pyvelo.config.compiler import registry
from pyvelo.config.compiler.baseline import Baseline, Binding
from pyvelo.config.compiler.changes import LossReport
from pyvelo.config.compiler.claims import Claim, ExactMembers, Missing, expand
from pyvelo.config.compiler.compose import compose
from pyvelo.config.compiler.features.lan import LOSSES
from pyvelo.config.compiler.graph import Graph, Relation
from pyvelo.config.compiler.issues import ProofId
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
from pyvelo.config.compiler.loss_contract import LossFeature
from pyvelo.config.compiler.losses import Clear, authorize_losses, removal_fragments
from pyvelo.config.compiler.queries import module_need
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.registry import parse_part
from pyvelo.config.compiler.source import Manifest, SourceDoc, SourceFile, parse_source
from pyvelo.config.compiler.values import Absent, Fact, Known, Unknown
from pyvelo.core.identity import EdgeId, EdgeIdentity, ProfileId, ProfileIdentity

_PARENT: Final = Entity(TENANT, Key("Profile", "parent"), 1)
_LEFT: Final = Entity(TENANT, Key("Edge", "left"), 2)
_RIGHT: Final = Entity(TENANT, Key("Edge", "right"), 1)
_ROW: Final = (Field("vlans"), Member("staff"))
_VLAN: Final = Slot(_PARENT, Layer.PROFILE, _ROW, Facet.MEMBER)
_POOL: Final = Slot(_LEFT, Layer.LOCAL, (*_ROW, Field("pool")), Facet.VALUE)


def _before(right: Subject = _RIGHT, *, left: Subject = _LEFT) -> Graph:
    graph = covered(
        module_need(TENANT, ProfileId(1)),
        module_need(TENANT, EdgeId(1)),
        module_need(TENANT, EdgeId(2)),
    )
    facts: dict[Slot, Fact] = {
        _VLAN: Known(10),
        Slot(_PARENT, Layer.PROFILE, (), Facet.MEMBER): Known(value=True),
        Slot(
            _PARENT, Layer.PROFILE, (Field("firewall"), Field("enabled")), Facet.VALUE
        ): Known(value=False),
        replace(_VLAN, facet=Facet.SELECTOR): Known(value=False),
        replace(_POOL, owner=left): Known((2, 100, 0)),
        Slot(_PARENT, Layer.PROFILE, (), Facet.EXISTS): Known(value=True),
    }
    relations: list[Relation] = []
    for edge, address in ((left, "192.0.2.1/24"), (right, "198.51.100.1/24")):
        assignment = Slot(edge, Layer.LOCAL, (Field("profile"),), Facet.REFERENCE)
        facts[assignment] = Known(_PARENT)
        relations.append(Relation(assignment, "assignment", _PARENT, ()))
        facts[Slot(edge, Layer.LOCAL, (), Facet.EXISTS)] = Known(value=True)
        facts[Slot(edge, Layer.LOCAL, (), Facet.MEMBER)] = Known(value=True)
        facts[Slot(edge, Layer.LOCAL, _ROW, Facet.MEMBER)] = Known(10)
        facts[Slot(edge, Layer.LOCAL, (*_ROW, Field("address")), Facet.VALUE)] = Known(
            IPv4Interface(address)
        )
    return replace(graph, facts=facts, relations=tuple(relations))


def _after(before: Graph) -> Graph:
    return replace(before, facts={**before.facts, _VLAN: Absent(ProofId(1, 1))})


def test_a_parent_cascade_needs_one_clear_per_independent_local_value() -> None:
    before = _before()
    after = _after(before)
    parent = Claim(
        Address(_PARENT.key, (Field("vlans"),), Facet.MEMBER),
        ExactMembers(()),
        (ORIGIN,),
    )
    initial = authorize_losses(before, after, (parent,))
    assert not initial.allowed
    assert len(initial.required) == 3
    assert all(loss.cause == _VLAN for loss in initial.required)
    parts = removal_fragments(initial)
    assert len(parts) == 2
    authored = tuple(c for part in parts for c in expand(part))
    assert len(authored) == 3
    assert all(c.predicate == Missing() for c in authored)
    clears = tuple(Clear.bind(c, initial) for c in authored)
    two = authorize_losses(before, after, clears[:2])
    assert not two.allowed
    assert len(removal_fragments(two)) == 1
    assert authorize_losses(before, after, clears).allowed
    assert not authorize_losses(before, after, authored).allowed
    extra = replace(
        before, facts={**before.facts, replace(_POOL, owner=_RIGHT): Known((2, 10, 0))}
    )
    for graph in (
        extra,
        replace(before, facts={**before.facts, _POOL: Known((2, 101, 0))}),
        _before(replace(_RIGHT, generation=2)),
        replace(before, coverage=before.coverage[:-1]),
        replace(before, facts={**before.facts, _POOL: Unknown("unread")}),
    ):
        assert not authorize_losses(graph, _after(graph), clears).allowed


def test_external_consumers_need_a_binding_proposal_and_cannot_be_auto_adopted() -> (
    None
):
    outside = External(TENANT, EdgeIdentity("<selector>", 2, UUID(int=20)))
    before = _before(outside)
    report = authorize_losses(before, _after(before), ())
    assert report.selectors == (outside,)
    assert len(report.required) == 3
    assert not report.allowed


def test_direct_clear_and_unknown_projection_are_distinct_from_preservation() -> None:
    before = _before()
    assert authorize_losses(before, before, ()).allowed
    after = replace(before, facts={**before.facts, _POOL: Absent(ProofId(1, 1))})
    report = authorize_losses(before, after, ())
    assert len(report.required) == 1
    assert not report.allowed
    unknown = replace(before, facts={**before.facts, _POOL: Unknown("unread")})
    assert not authorize_losses(before, unknown, ()).allowed


def test_clears_cannot_follow_a_changed_tag_or_an_unread_parent() -> None:
    before = _before()
    report = authorize_losses(before, _after(before), ())
    clears = tuple(
        Clear.bind(c, report)
        for part in removal_fragments(report)
        for c in expand(part)
    )
    other = replace(
        before,
        facts={s: Known(20) if s.path == _ROW else f for s, f in before.facts.items()},
    )
    assert not authorize_losses(other, _after(other), clears).allowed
    unknown = replace(before, facts={**before.facts, _VLAN: Unknown("unread")})
    assert not authorize_losses(before, unknown, ()).allowed
    assert not authorize_losses(unknown, _after(unknown), ()).allowed


def test_an_unbound_native_vlan_requires_a_reviewed_child_key() -> None:
    before = _before()
    path = (Field("vlans"), Member(str(UUID(int=1))), Member("10"))
    native = replace(
        before,
        facts={
            replace(s, path=(*path, *s.path[2:])) if s.path[:2] == _ROW else s: v
            for s, v in before.facts.items()
        },
    )
    after = replace(
        native, facts={**native.facts, replace(_VLAN, path=path): Absent(ProofId(1, 1))}
    )
    assert authorize_losses(native, after, ()).unread


def test_simulated_parent_removal_yields_review_fragments_and_no_early_edge_goals() -> (
    None
):
    before = _before()
    bindings = (
        Binding(
            _PARENT, External(TENANT, ProfileIdentity("<selector>", 1, UUID(int=99)))
        ),
        Binding(_LEFT, External(TENANT, EdgeIdentity("<selector>", 1, UUID(int=10)))),
        Binding(_RIGHT, External(TENANT, EdgeIdentity("<selector>", 2, UUID(int=11)))),
    )
    base = Baseline(TENANT, 1, bindings)
    parent = Claim(Address(_PARENT.key, _ROW, Facet.MEMBER), Missing(), (ORIGIN,))
    intent = replace(EMPTY, claims=(parent,))
    initial = reconcile(intent, before, base)
    assert initial.blocked
    assert len(initial.losses.required) == 3
    fragments = removal_fragments(initial.losses)
    assert len(fragments) == 2
    clears = tuple(
        Clear.bind(c, initial.losses) for part in fragments for c in expand(part)
    )
    reviewed = reconcile(replace(intent, claims=(parent, *clears)), before, base)
    assert reviewed.losses.allowed
    assert not reviewed.blocked
    assert isinstance(
        reviewed.target.facts[replace(_VLAN, facet=Facet.SELECTOR)], Absent
    )
    assert [g.slot for g in reviewed.goals] == [_VLAN]
    assert isinstance(reviewed.target.facts[_POOL], Absent)


def test_an_unbound_parent_is_held_even_without_an_independent_local_loss() -> None:
    parent = replace(
        _VLAN, path=(Field("vlans"), Member(str(UUID(int=1))), Member("10"))
    )
    before = replace(covered(), facts={parent: Known(10)})
    after = replace(before, facts={parent: Absent(ProofId(1, 1))})
    assert not authorize_losses(before, after, ()).allowed


def test_shared_mirrors_disappear_with_the_parent_without_a_local_clear() -> None:
    before = _before()
    mode = replace(_VLAN, path=(*_ROW, Field("mode")), facet=Facet.VALUE)
    address = replace(_POOL, path=(*_ROW, Field("address")))
    known = before.facts[address]
    facts = {s: v for s, v in before.facts.items() if s != _POOL}
    facts[mode] = Known("shared")
    facts[replace(address, owner=_RIGHT)] = known
    facts[replace(address, owner=_PARENT, layer=Layer.PROFILE)] = known
    before = replace(before, facts=facts)
    base = Baseline(
        TENANT,
        1,
        (
            Binding(
                _PARENT,
                External(TENANT, ProfileIdentity("<selector>", 1, UUID(int=99))),
            ),
        ),
    )
    clear = Claim(Address(_PARENT.key, _ROW, Facet.MEMBER), Missing(), (ORIGIN,))
    result = reconcile(replace(EMPTY, claims=(clear,)), before, base)
    assert result.losses.allowed
    assert not result.losses.required
    assert isinstance(result.target.facts[address], Absent)


def _register_losses(
    monkeypatch: pytest.MonkeyPatch, first: LossFeature, second: LossFeature
) -> None:
    features = registry.FEATURES.by_kind
    configured = registry.Registry(
        (
            features["AddressGroup"],
            replace(features["Profile"], loss=first),
            replace(features["Edge"], loss=second),
        )
    )
    monkeypatch.setattr(registry, "FEATURES", configured)


def _split_fields(
    monkeypatch: pytest.MonkeyPatch, unreviewed: Slot | None = None
) -> None:
    addresses = replace(LOSSES, fields=frozenset({Field("address")}))
    pools = replace(
        LOSSES,
        fields=frozenset({Field("pool")}),
        valid_row=lambda candidate: candidate != unreviewed,
    )
    _register_losses(monkeypatch, addresses, pools)


def test_a_clear_requires_a_reviewed_row_for_every_local_field(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    before = _before()
    after = replace(before, facts={**before.facts, _POOL: Absent(ProofId(1, 1))})
    row = replace(_POOL, path=_ROW, facet=Facet.MEMBER)
    assert not authorize_losses(before, after, ()).unread
    _split_fields(monkeypatch, row)
    report = authorize_losses(before, after, ())
    assert row in report.unread
    assert [loss.path for loss in report.missing] == [_POOL.path]
    (fragment,) = removal_fragments(report)
    assert [c.address.path for c in expand(fragment)] == [_POOL.path]


def test_shared_renderer_combines_fields_in_one_retirement_part_per_owner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    before = _before()
    _split_fields(monkeypatch)
    parent_report = authorize_losses(before, _after(before), ())
    fragments = removal_fragments(parent_report)
    target = EMPTY.target
    assert target is not None
    spec = {"connection": target.connection, "enterprise": target.enterprise}
    header = {"version": 2, "kind": "Target", "key": target.key, "spec": spec}
    (workspace,) = parse_source(PurePosixPath("target.yaml"), dumps(header))
    parts = sorted((*fragments, parse_part(workspace)), key=lambda p: p.source.file)
    manifest = Manifest(
        tuple(
            SourceFile(
                p.source.file, sha256(p.source.text.encode()).hexdigest(), (p.source,)
            )
            for p in parts
        )
    )
    intent = compose(parts, manifest)
    assert not intent.issues
    assert len(fragments) == 2
    assert len(intent.claims) == len(parent_report.missing) == 3
    clears = tuple(Clear.bind(claim, parent_report) for claim in intent.claims)
    assert authorize_losses(before, _after(before), clears).allowed


def test_distinct_renderers_keep_global_selector_numbers_and_only_their_losses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    left = External(TENANT, EdgeIdentity(_LEFT.key.alias, 1, UUID(int=10)))
    right = External(TENANT, EdgeIdentity(_RIGHT.key.alias, 2, UUID(int=20)))
    before = _before(right, left=left)
    pool = replace(_POOL, owner=left)
    other = replace(pool, path=(Field("vlans"), Member("guest"), Field("pool")))
    row = replace(other, path=other.path[:-1], facet=Facet.MEMBER)
    before = replace(
        before,
        facts={**before.facts, row: Known(20), other: before.facts[pool]},
    )
    address = replace(_POOL, owner=right, path=(*_ROW, Field("address")))
    clears = dict.fromkeys((pool, other, address), Absent(ProofId(1, 1)))
    after = replace(before, facts={**before.facts, **clears})

    def render_right(report: LossReport) -> tuple[SourceDoc, ...]:
        assert report.required == report.missing
        assert [loss.subject for loss in report.missing] == [right]
        return LOSSES.render(report)

    first = replace(LOSSES, fields=frozenset({Field("pool")}))
    second = replace(LOSSES, fields=frozenset({Field("address")}), render=render_right)
    _register_losses(monkeypatch, first, second)
    report = authorize_losses(before, after, ())
    parts = removal_fragments(report)
    assert [part.header.key for part in parts] == ["external-1", "external-2"]
    assert [len(expand(part)) for part in parts] == [2, 1]
