from dataclasses import replace
from typing import Final

from compiler_graphs import ORIGIN, covered
from compiler_readings import TENANT
from pyvelo.config.compiler.claims import (
    Claim,
    Contains,
    ExactMembers,
    Excludes,
    First,
    Last,
    Precedes,
    Predicate,
)
from pyvelo.config.compiler.compose import merge_claims
from pyvelo.config.compiler.keys import (
    Address,
    Entity,
    Facet,
    Field,
    Key,
    Layer,
    Member,
    Slot,
)
from pyvelo.config.compiler.order import OrderConflict, Ordered, order
from pyvelo.config.compiler.projection import project
from pyvelo.config.compiler.values import Known

_A: Final = Member("a")
_B: Final = Member("b")
_C: Final = Member("c")
_D: Final = Member("d")
_PROFILE: Final = Entity(TENANT, Key("Profile", "parent"), 1)
_PATH: Final = (
    Field("segments"),
    Member("global"),
    Field("firewall"),
    Field("outbound"),
)


def _constraints(*predicates: Predicate) -> tuple[Claim, ...]:
    return tuple(
        Claim(
            Address(
                _PROFILE.key,
                _PATH,
                Facet.ORDER if isinstance(p, (First, Last, Precedes)) else Facet.MEMBER,
            ),
            p,
            (ORIGIN,),
        )
        for p in predicates
    )


def _sorted(*predicates: Predicate) -> Ordered:
    result = order((_A, _B), _constraints(*predicates))
    assert isinstance(result, Ordered)
    return result


def test_insert_and_move_preserve_the_untouched_subsequence() -> None:
    first = _sorted(Contains(_C), First(_C))
    assert first.keys == (_C, _A, _B)
    assert [(m.member, m.kind) for m in first.moves] == [(_C, "insert")]
    moved = _sorted(Precedes(_B, _A))
    assert moved.keys == (_B, _A)
    assert [m.kind for m in moved.moves] == ["move"]
    assert _sorted(Contains(_C), Precedes(_C, _B)).keys == (_A, _C, _B)
    assert _sorted(Contains(_C), Precedes(_A, _C)).keys == (_A, _C, _B)
    assert _sorted(Contains(_C), Last(_C)).keys == (_A, _B, _C)
    assert _sorted(ExactMembers(())).keys == ()
    assert _sorted(ExactMembers((_B, _C))).keys == (_B, _C)
    assert _sorted(Excludes(_A)).keys == (_B,)


def test_ambiguous_insertions_cycles_and_missing_anchors_are_refused() -> None:
    for predicates in (
        (Precedes(_A, _B), Precedes(_B, _A)),
        (Contains(_C),),
        (Contains(_C), Precedes(_C, _D)),
        (Excludes(_B), Precedes(_A, _B)),
        (Contains(_C), Contains(_D), Precedes(_A, _C), Precedes(_A, _D)),
        (First(_A), First(_B)),
    ):
        assert isinstance(order((_A, _B), _constraints(*predicates)), OrderConflict)
    result = order((), _constraints(Contains(_C)))
    assert isinstance(result, Ordered)
    assert result.keys == (_C,)


def test_profile_first_still_follows_an_edge_local_allow() -> None:
    local = Entity(TENANT, Key("Edge", "consumer"), 1)
    assignment = Slot(local, Layer.LOCAL, (Field("profile"),), Facet.REFERENCE)
    parent = Slot(_PROFILE, Layer.PROFILE, _PATH, Facet.ORDER)
    edge = replace(parent, owner=local, layer=Layer.LOCAL)
    rows = _sorted(Contains(_C), First(_C)).keys
    allow = replace(edge, path=(*_PATH, _D), facet=Facet.MEMBER)
    graph = replace(
        covered(),
        facts={
            assignment: Known(_PROFILE),
            Slot(local, Layer.LOCAL, (), Facet.MEMBER): Known(value=True),
            Slot(_PROFILE, Layer.PROFILE, (), Facet.MEMBER): Known(value=True),
            Slot(_PROFILE, Layer.PROFILE, (), Facet.EXISTS): Known(value=True),
            edge: Known((_D,)),
            parent: Known(rows),
            replace(
                allow, path=(*allow.path, Field("action")), facet=Facet.VALUE
            ): Known("allow"),
        },
        collections={
            edge: (allow,),
            parent: tuple(
                replace(parent, path=(*_PATH, key), facet=Facet.MEMBER) for key in rows
            ),
        },
    )
    effective = replace(edge, layer=Layer.EFFECTIVE)
    result = project(graph, frozenset({local}))
    assert result.facts[effective] == Known((_D, _C, _A, _B))
    assert result.collections[effective][0] == allow


def test_placements_follow_moving_anchors_and_need_a_connection_to_survivors() -> None:
    assert isinstance(
        order((_A, _B), _constraints(Contains(_C), Contains(_D), Precedes(_C, _D))),
        OrderConflict,
    )
    assert _sorted(Contains(_C), Precedes(_B, _C), Precedes(_C, _A)).keys == (
        _B,
        _C,
        _A,
    )
    result = order(
        (_A, _B, _C),
        _constraints(Precedes(_C, _A), Contains(_D), Precedes(_C, _D, move_after=True)),
    )
    assert isinstance(result, Ordered)
    assert result.keys == (_C, _D, _A, _B)


def test_equal_precedence_keeps_both_contributors_placement_intent() -> None:
    left, right = _constraints(Precedes(_A, _B), Precedes(_A, _B, move_after=True))
    assert order((_B, _C, _A), merge_claims((left, right))) == order(
        (_B, _C, _A), merge_claims((right, left))
    )


def test_first_position_preserves_the_insertion_anchor() -> None:
    result = order(
        (_A, _B, _C), _constraints(First(_A), Contains(_D), Precedes(_D, _C))
    )
    assert isinstance(result, Ordered)
    assert result.keys == (_A, _B, _D, _C)


def test_a_bound_virtual_edge_uses_the_legacy_profile_block_if_needed() -> None:
    edge = Entity(TENANT, Key("Edge", "consumer"), 1)
    assignment = Slot(edge, Layer.LOCAL, (Field("profile"),), Facet.REFERENCE)
    path = (Field("ports"), Member("INTERNET1"))
    model = (Field("models"), Member("edge500"))
    graph = replace(
        covered(),
        facts={
            assignment: Known(_PROFILE),
            Slot(edge, Layer.LOCAL, (), Facet.MEMBER): Known(value=True),
            Slot(edge, Layer.LOCAL, (Field("family"),), Facet.VALUE): Known("virtual"),
            Slot(_PROFILE, Layer.PROFILE, (), Facet.MEMBER): Known(value=True),
            Slot(_PROFILE, Layer.PROFILE, (), Facet.EXISTS): Known(value=True),
            Slot(_PROFILE, Layer.PROFILE, model, Facet.MEMBER): Known(value=True),
            Slot(_PROFILE, Layer.PROFILE, (*model, *path), Facet.MEMBER): Known(
                "routed"
            ),
        },
    )
    assert project(graph, frozenset({edge})).facts.get(
        Slot(edge, Layer.EFFECTIVE, path, Facet.MEMBER)
    ) == Known("routed")
