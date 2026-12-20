from dataclasses import replace
from typing import Final

import pytest
from compiler_graphs import ORIGIN, covered
from compiler_readings import TENANT
from pyvelo.config.compare import compare_field
from pyvelo.config.compiler.baseline import Baseline, BoundClaim, Previous
from pyvelo.config.compiler.claims import (
    Claim,
    Contains,
    Equals,
    ExactMembers,
    First,
    Missing,
    Predicate,
)
from pyvelo.config.compiler.compare import compare, decide
from pyvelo.config.compiler.compose import merge_claims
from pyvelo.config.compiler.issues import ProofId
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
from pyvelo.config.compiler.values import Absent, Inconsistent, Known, Unknown

_KEY: Final = Key("Edge", "local")
_SLOT: Final = Slot(
    Entity(TENANT, _KEY, 1),
    Layer.LOCAL,
    (Field("vlans"), Member("one"), Field("address")),
    Facet.VALUE,
)
_PRIOR: Final = Previous(_SLOT, Equals(1), Known(1), origins=(ORIGIN,))


def _claim(predicate: Predicate, slot: Slot = _SLOT) -> Claim:
    return Claim(Address(_KEY, slot.path, slot.facet), predicate, (ORIGIN,))


@pytest.mark.parametrize(
    ("wanted", "other", "expected"),
    [(1, 2, "drift"), (3, 2, "conflict"), (3, 3, "converged"), (3, 1, "apply")],
)
def test_changes_under_the_same_authority_match_the_existing_comparison(
    wanted: int, other: int, expected: str
) -> None:
    decision = decide(_PRIOR, _claim(Equals(wanted)), Known(other))
    assert decision.outcome == expected == compare_field(1, wanted, other).value
    assert decision.observed == Known(other)
    assert decision.previous == _PRIOR


def test_omission_releases_even_when_the_observation_changed() -> None:
    assert decide(_PRIOR, None, Known(2)).outcome == "release"
    assert decide(None, None, Known(2)).outcome == "preserve"
    wanted = _claim(Equals(3))
    assert decide(None, wanted, Known(2)).outcome == "acquire"
    for unread in (Unknown("unread"), Inconsistent(())):
        assert decide(None, wanted, unread).outcome == "hold"
        assert decide(_PRIOR, None, unread).outcome == "release"
    assert decide(_PRIOR, _claim(Equals(1)), Known(value=True)).outcome == "drift"


def test_absence_is_compared_independently_of_proof_identity() -> None:
    old = Previous(_SLOT, Missing(), Absent(ProofId(1, 0)))
    now = Absent(ProofId(2, 0))
    assert decide(old, _claim(Equals(3)), now).outcome == "apply"
    assert decide(old, _claim(Missing()), now).outcome == "converged"


def test_departing_contributors_only_change_ownership() -> None:
    previous = replace(_PRIOR, origins=(ORIGIN, replace(ORIGIN, part="shared")))
    graph = replace(covered(), facts={_SLOT: Known(1)})
    base = Baseline(TENANT, 2, previous=(previous,))
    (result,) = compare((BoundClaim(_SLOT, _claim(Equals(1))),), graph, base)
    assert result.decision.outcome == "converged"
    assert result.owner_edit
    assert result.owner_edit.after == (ORIGIN,)
    (released,) = compare((), replace(graph, facts={_SLOT: Known(2)}), base)
    assert released.decision.outcome == "release"
    assert released.owner_edit
    assert released.owner_edit.after == ()


def test_verified_progress_cannot_excuse_a_different_intermediate() -> None:
    base = Baseline(
        TENANT, 2, previous=(_PRIOR,), progress=(Previous(_SLOT, Equals(2), Known(2)),)
    )
    wanted = (BoundClaim(_SLOT, _claim(Equals(3))),)
    for value, expected in (
        (2, "apply"),
        (1, "conflict"),
        (4, "conflict"),
        (3, "converged"),
    ):
        (result,) = compare(
            wanted, replace(covered(), facts={_SLOT: Known(value)}), base
        )
        assert result.decision.outcome == expected
        assert result.decision.previous == _PRIOR


def test_exact_membership_detects_an_extra_member_but_a_partial_claim_does_not() -> (
    None
):
    a, b, c = Member("a"), Member("b"), Member("c")
    slot = replace(_SLOT, facet=Facet.MEMBER)
    exact = ExactMembers((a, b))
    old = Previous(slot, exact, Known((a, b)))
    assert decide(old, _claim(exact, slot), Known((a, b, c))).outcome == "drift"
    assert (
        decide(None, _claim(Contains(a), slot), Known((a, b, c))).outcome == "converged"
    )
    assert decide(None, _claim(First(a), slot), Known((a, c, b))).outcome == "converged"
    claims = (BoundClaim(slot, _claim(exact, slot)),)
    prior = replace(old, predicate=Contains(a))
    (result,) = compare(
        claims,
        replace(covered(), facts={slot: Known((b,))}),
        Baseline(TENANT, 1, previous=(prior,)),
    )
    assert result.decision.blocked


def test_a_conflicting_selector_blocks_descendant_changes_regardless_of_order() -> None:
    parent = replace(_SLOT, path=_SLOT.path[:-1], facet=Facet.SELECTOR)
    base = Baseline(
        TENANT, 2, previous=(_PRIOR, Previous(parent, Equals("old"), Known("old")))
    )
    graph = replace(covered(), facts={parent: Known("other"), _SLOT: Known(1)})
    wanted = (
        BoundClaim(_SLOT, _claim(Equals(3))),
        BoundClaim(parent, _claim(Equals("new"), parent)),
    )
    results = compare(wanted, graph, base)
    assert {r.slot: r.decision.outcome for r in results} == {
        parent: "conflict",
        _SLOT: "hold",
    }


def test_authority_changes_compare_only_the_bits_that_remain_owned() -> None:
    a, b = Member("a"), Member("b")
    old = Previous(_SLOT, ExactMembers((a, b)), Known((a, b)))
    base = Baseline(TENANT, 1, previous=(old,))
    graph = replace(covered(), facts={_SLOT: Known((b,))})
    bit = BoundClaim(_SLOT, _claim(Contains(a)))
    retained, released = compare((bit,), graph, base)
    assert retained.decision.outcome == "drift"
    assert released.decision.outcome == "release"
    partial = replace(old, predicate=Contains(a))
    exact = BoundClaim(_SLOT, _claim(ExactMembers((b,))))
    wider = replace(base, previous=(partial,))
    assert compare((exact,), graph, wider)[0].decision.outcome == "converged"
    assert compare((exact,), covered(), wider)[0].decision.outcome == "hold"
    assert (
        compare(
            (bit,),
            graph,
            replace(base, previous=(), progress=(replace(old, predicate=Contains(b)),)),
        )[0].decision.outcome
        == "acquire"
    )


def test_a_released_selector_still_protects_against_editing_the_wrong_variant() -> None:
    parent = replace(_SLOT, path=_SLOT.path[:-1], facet=Facet.SELECTOR)
    base = Baseline(
        TENANT, 2, previous=(_PRIOR, Previous(parent, Equals("old"), Known("old")))
    )
    graph = replace(covered(), facts={parent: Known("other"), _SLOT: Known(1)})
    wanted = (BoundClaim(_SLOT, _claim(Equals(3))),)
    assert [r.decision.outcome for r in compare(wanted, graph, base)] == [
        "hold",
        "release",
    ]


def test_source_coordinates_do_not_change_contributor_identity() -> None:
    wanted = replace(_claim(Equals(1)), origins=(replace(ORIGIN, line=10),))
    (result,) = compare(
        (BoundClaim(_SLOT, wanted),),
        replace(covered(), facts={_SLOT: Known(1)}),
        Baseline(TENANT, 1, previous=(_PRIOR,)),
    )
    assert result.owner_edit is None


def test_compatible_exact_and_partial_decisions_are_independent_of_claim_order() -> (
    None
):
    a, b = Member("a"), Member("b")
    prior = Previous(_SLOT, ExactMembers((a,)), Known((a,)))
    base = Baseline(TENANT, 1, previous=(prior,))
    graph = replace(covered(), facts={_SLOT: Known((a,))})
    exact = BoundClaim(_SLOT, _claim(ExactMembers((a, b))))
    bit = BoundClaim(_SLOT, _claim(Contains(b)))
    for claims in ((exact, bit), (bit, exact)):
        assert [r.decision.outcome for r in compare(claims, graph, base)] == [
            "apply",
            "apply",
        ]


def test_numeric_and_boolean_intent_do_not_merge_or_mask_a_conflict() -> None:
    assert decide(_PRIOR, _claim(Equals(value=True)), Known(2)).outcome == "conflict"
    assert (
        len(
            merge_claims(
                (_claim(Equals(1)), _claim(Equals(value=True)), _claim(Equals(1.0)))
            )
        )
        == 3
    )
