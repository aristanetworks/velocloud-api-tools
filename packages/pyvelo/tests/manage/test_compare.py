from typing import Final

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pyvelo.core.json import ABSENT, Json, Value, same_json
from pyvelo.manage.compare import (
    Action,
    FieldChange,
    FieldOutcome,
    RefusalKind,
    ResourceComparison,
    compare_field,
    compare_resource,
)
from pyvelo.manage.flatten import FieldPath, Flat, Leaves
from pyvelo.manage.life import Life
from pyvelo.manage.model import RESOURCES, ResourceKey
from pyvelo.manage.ownership import Kind

EDGE = ResourceKey("Edge", "branch-1")
LIFE = Life.RECORDED
FIXED = "fixed after creation; only the VCO changes it, then the files follow"
FIXED_CHANGED = "a field fixed after creation changed; nothing is written"
NOT_OURS = (
    "exists in the VCO but was not created from these files;"
    " importing it is not supported yet"
)


def flat(leaves: Leaves, *fixed: FieldPath) -> Flat:
    return Flat(leaves, frozenset(fixed))


@pytest.mark.parametrize(
    ("previous", "desired", "observed", "outcome"),
    [
        (1, 1, 1, FieldOutcome.NOTHING),
        (ABSENT, ABSENT, ABSENT, FieldOutcome.NOTHING),
        (1, 2, 1, FieldOutcome.APPLY),
        (1, ABSENT, 1, FieldOutcome.APPLY),
        (ABSENT, 1, ABSENT, FieldOutcome.APPLY),
        (True, 1, True, FieldOutcome.APPLY),
        (1, 1, 2, FieldOutcome.DRIFT),
        (1, 1, ABSENT, FieldOutcome.DRIFT),
        (ABSENT, ABSENT, 1, FieldOutcome.DRIFT),
        (1, 2, 2, FieldOutcome.CONVERGED),
        (ABSENT, 1, 1, FieldOutcome.CONVERGED),
        (1, ABSENT, ABSENT, FieldOutcome.CONVERGED),
        (1, 2, 3, FieldOutcome.CONFLICT),
        (ABSENT, 1, 2, FieldOutcome.CONFLICT),
        (1, ABSENT, 2, FieldOutcome.CONFLICT),
        (1, 2, ABSENT, FieldOutcome.CONFLICT),
    ],
)
def test_compare_field_table(
    previous: Value, desired: Value, observed: Value, outcome: FieldOutcome
) -> None:
    assert compare_field(previous, desired, observed) is outcome


_DRAWN = st.sampled_from([ABSENT, 0, 1, "a", True, False])


def _eq(a: Value, b: Value) -> bool:
    return a is b if ABSENT in (a, b) else same_json(a, b)


@given(_DRAWN, _DRAWN, _DRAWN)
def test_compare_field_is_total(
    previous: Value, desired: Value, observed: Value
) -> None:
    pd, po, do = _eq(previous, desired), _eq(previous, observed), _eq(desired, observed)
    patterns = {
        FieldOutcome.NOTHING: pd and po,
        FieldOutcome.APPLY: po and not pd,
        FieldOutcome.DRIFT: pd and not po,
        FieldOutcome.CONVERGED: do and not pd,
        FieldOutcome.CONFLICT: not (pd or po or do),
    }
    assert sum(patterns.values()) == 1
    assert patterns[compare_field(previous, desired, observed)]


def test_create() -> None:
    desired = flat({("model",): "edge610", ("site", "city"): "Leeds"}, ("model",))
    assert compare_resource(
        EDGE, None, desired, None, unfinished=False, life=Life.TO_CREATE
    ) == ResourceComparison(
        EDGE,
        Action.CREATE,
        (
            FieldChange(("model",), FieldOutcome.APPLY, ABSENT, "edge610", ABSENT),
            FieldChange(("site", "city"), FieldOutcome.APPLY, ABSENT, "Leeds", ABSENT),
        ),
        Life.TO_CREATE,
    )


def test_update_with_apply_drift_and_conflict_lines() -> None:
    previous = flat({("d",): 1, ("c",): 1, ("b",): 1, ("a",): 1})
    desired = flat({("d",): 2, ("c",): 1, ("b",): 2, ("a",): 1})
    observed = flat({("d",): 3, ("c",): 2, ("b",): 1, ("a",): 1})
    assert compare_resource(
        EDGE, previous, desired, observed, unfinished=False, life=Life.RECORDED
    ) == ResourceComparison(
        EDGE,
        Action.UPDATE,
        (
            FieldChange(("b",), FieldOutcome.APPLY, 1, 2, 1),
            FieldChange(("c",), FieldOutcome.DRIFT, 1, 1, 2),
            FieldChange(("d",), FieldOutcome.CONFLICT, 1, 2, 3),
        ),
        LIFE,
    )


def test_refuse_a_vco_resource_not_created_from_the_files() -> None:
    same = flat({("a",): 1})
    assert compare_resource(
        EDGE, None, same, same, unfinished=False, life=Life.NOT_OURS
    ) == ResourceComparison(EDGE, Action.REFUSE, (), Life.NOT_OURS, NOT_OURS)


def test_an_unfinished_create_replaces_observed_content() -> None:
    desired = flat({("a",): 1})
    observed = flat({("a",): 1, ("extra",): 2})
    assert compare_resource(
        EDGE, None, desired, observed, unfinished=True, life=Life.BUILDING
    ) == ResourceComparison(
        EDGE,
        Action.UPDATE,
        (FieldChange(("extra",), FieldOutcome.APPLY, 2, ABSENT, 2),),
        Life.BUILDING,
    )


def test_missing_shows_a_header_only() -> None:
    assert compare_resource(
        EDGE,
        flat({("a",): 1}),
        flat({("a",): 2}),
        None,
        unfinished=False,
        life=Life.MISSING,
    ) == ResourceComparison(EDGE, Action.MISSING, (), Life.MISSING, RefusalKind.MISSING)


def test_recreate_what_the_engine_made_but_never_recorded() -> None:
    desired = flat({("a",): 1})
    assert compare_resource(
        EDGE, None, desired, None, unfinished=True, life=Life.TO_CREATE
    ) == ResourceComparison(
        EDGE,
        Action.CREATE,
        (FieldChange(("a",), FieldOutcome.APPLY, ABSENT, 1, ABSENT),),
        Life.TO_CREATE,
    )


def test_remove() -> None:
    same = flat({("a",): 1})
    assert compare_resource(
        EDGE, same, None, same, unfinished=False, life=Life.REMOVING, retired=True
    ) == ResourceComparison(
        EDGE,
        Action.REMOVE,
        (FieldChange(("a",), FieldOutcome.APPLY, 1, ABSENT, 1),),
        Life.REMOVING,
    )


def test_remove_is_refused_while_the_vco_holds_changes() -> None:
    previous = flat({("a",): 1, ("b",): 1, ("c",): 1})
    observed = flat({("a",): 1, ("b",): 2, ("c",): 1})
    assert compare_resource(
        EDGE,
        previous,
        None,
        observed,
        unfinished=False,
        life=Life.RECORDED,
        retired=True,
    ) == ResourceComparison(
        EDGE,
        Action.REFUSE,
        (
            FieldChange(("a",), FieldOutcome.APPLY, 1, ABSENT, 1),
            FieldChange(("b",), FieldOutcome.CONFLICT, 1, ABSENT, 2),
            FieldChange(("c",), FieldOutcome.APPLY, 1, ABSENT, 1),
        ),
        LIFE,
        RefusalKind.RETIRED_CHANGED,
    )


def test_forget() -> None:
    previous = flat({("a",): 1})
    assert compare_resource(
        EDGE, previous, None, None, unfinished=False, life=Life.GONE
    ) == ResourceComparison(
        EDGE,
        Action.FORGET,
        (FieldChange(("a",), FieldOutcome.CONVERGED, 1, ABSENT, ABSENT),),
        Life.GONE,
    )


def test_changing_an_edge_model_is_refused() -> None:
    previous = flat({("model",): "edge610", ("name",): "x"}, ("model",))
    desired = flat({("model",): "edge620", ("name",): "y"}, ("model",))
    assert compare_resource(
        EDGE, previous, desired, previous, unfinished=False, life=Life.RECORDED
    ) == ResourceComparison(
        EDGE,
        Action.REFUSE,
        (
            FieldChange(
                ("model",), FieldOutcome.REFUSED, "edge610", "edge620", "edge610", FIXED
            ),
            FieldChange(("name",), FieldOutcome.APPLY, "x", "y", "x"),
        ),
        LIFE,
        FIXED_CHANGED,
    )


def test_a_fixed_field_moved_only_in_the_vco_is_drift() -> None:
    files = flat({("model",): "edge610"}, ("model",))
    observed = flat({("model",): "edge620"})
    assert compare_resource(
        EDGE, files, files, observed, unfinished=False, life=Life.RECORDED
    ) == ResourceComparison(
        EDGE,
        Action.DRIFT,
        (FieldChange(("model",), FieldOutcome.DRIFT, "edge610", "edge610", "edge620"),),
        LIFE,
    )


def test_files_following_a_new_edge_model_converge() -> None:
    previous = flat({("model",): "edge610"}, ("model",))
    desired = flat({("model",): "edge620"}, ("model",))
    observed = flat({("model",): "edge620"})
    assert compare_resource(
        EDGE, previous, desired, observed, unfinished=False, life=Life.RECORDED
    ) == ResourceComparison(
        EDGE,
        Action.CONVERGED,
        (
            FieldChange(
                ("model",), FieldOutcome.CONVERGED, "edge610", "edge620", "edge620"
            ),
        ),
        LIFE,
    )


@pytest.mark.parametrize(
    ("previous", "desired", "observed", "outcome", "action"),
    [
        (1, 2, 1, FieldOutcome.APPLY, Action.UPDATE),
        (1, 1, 2, FieldOutcome.DRIFT, Action.DRIFT),
        (1, 2, 3, FieldOutcome.CONFLICT, Action.DRIFT),
        (1, 2, 2, FieldOutcome.CONVERGED, Action.CONVERGED),
    ],
)
def test_header_says_what_will_be_written(
    previous: Json, desired: Json, observed: Json, outcome: FieldOutcome, action: Action
) -> None:
    assert compare_resource(
        EDGE,
        flat({("a",): previous}),
        flat({("a",): desired}),
        flat({("a",): observed}),
        unfinished=False,
        life=Life.RECORDED,
    ) == ResourceComparison(
        EDGE,
        action,
        (FieldChange(("a",), outcome, previous, desired, observed),),
        LIFE,
    )


def test_new_entries_named_by_digits_come_in_number_order() -> None:
    ten, two = ("segments", "10", "bgp"), ("segments", "2", "bgp")
    empty = flat({})
    result = compare_resource(
        EDGE,
        empty,
        flat({ten: {}, two: {}}),
        empty,
        unfinished=False,
        life=Life.RECORDED,
    )
    assert [change.path for change in result.changes] == [two, ten]


def test_nothing_changed_is_no_action() -> None:
    same = flat({("a",): 1})
    assert compare_resource(
        EDGE, same, same, same, unfinished=False, life=LIFE
    ) == ResourceComparison(EDGE, Action.NONE, (), LIFE)


def test_unmanaged_resource_is_left_alone() -> None:
    observed = flat({("a",): 1})
    assert compare_resource(
        EDGE, None, None, observed, unfinished=False, life=Life.ABSENT
    ) == ResourceComparison(EDGE, Action.NONE, (), Life.ABSENT)


ABANDONED = "created by an unfinished run and no longer in the files; deleted"


def test_a_change_under_a_held_path_is_held() -> None:
    previous = flat({("a",): 1})
    desired = flat({("vlans", "10", "vlan_id"): 10, ("a",): 2})
    result = compare_resource(
        EDGE,
        previous,
        desired,
        previous,
        unfinished=False,
        life=LIFE,
        held={("vlans",): "why"},
    )
    assert result.changes == (
        FieldChange(("a",), FieldOutcome.APPLY, 1, 2, 1),
        FieldChange(
            ("vlans", "10", "vlan_id"), FieldOutcome.HELD, ABSENT, 10, ABSENT, "why"
        ),
    )
    assert result.action is Action.UPDATE


def test_what_the_files_left_under_a_held_field_is_one_change_at_the_field() -> None:
    previous = flat({("vlans", "x", "id"): 10, ("vlans", "y", "id"): 20, ("a",): 1})
    desired = flat(
        {
            ("vlans", "w", "id"): 5,
            ("vlans", "x", "id"): 10,
            ("vlans", "y", "id"): 21,
            ("vlans", "z", "id"): 30,
            ("a",): 1,
        }
    )
    result = compare_resource(
        EDGE,
        previous,
        desired,
        flat({("a",): 1}),
        unfinished=False,
        life=LIFE,
        held={("vlans",): "why"},
    )
    held = FieldOutcome.HELD
    assert result.changes == (
        FieldChange(("vlans",), held, ABSENT, ABSENT, ABSENT, "why"),
        FieldChange(("vlans", "w", "id"), held, ABSENT, 5, ABSENT, "why"),
        FieldChange(("vlans", "y", "id"), held, 20, 21, ABSENT, "why"),
        FieldChange(("vlans", "z", "id"), held, ABSENT, 30, ABSENT, "why"),
    )
    assert result.action is Action.DRIFT


def test_only_held_changes_is_drift() -> None:
    previous = flat({("a",): 1})
    desired = flat({("vlans", "10", "vlan_id"): 10, ("a",): 1})
    result = compare_resource(
        EDGE,
        previous,
        desired,
        previous,
        unfinished=False,
        life=LIFE,
        held={("vlans",): "why"},
    )
    assert result.action is Action.DRIFT


def test_whole_resource_held() -> None:
    previous = flat({("a",): 1})
    desired = flat({("a",): 2, ("b",): 3})
    result = compare_resource(
        EDGE,
        previous,
        desired,
        previous,
        unfinished=False,
        life=LIFE,
        held={(): "edge runs its own firewall"},
    )
    assert {c.outcome for c in result.changes} == {FieldOutcome.HELD}
    assert {c.reason for c in result.changes} == {"edge runs its own firewall"}


def test_refused_wins_over_held() -> None:
    previous = flat({("model",): "edge610"}, ("model",))
    desired = flat({("model",): "edge620"}, ("model",))
    observed = flat({("model",): "edge610"}, ("model",))
    result = compare_resource(
        EDGE,
        previous,
        desired,
        observed,
        unfinished=False,
        life=LIFE,
        held={(): "r"},
    )
    assert [c.outcome for c in result.changes] == [FieldOutcome.REFUSED]


def test_a_fixed_field_a_hold_leaves_unread_is_held() -> None:
    desired = flat({("model",): "edge620"}, ("model",))
    result = compare_resource(
        EDGE, None, desired, flat({}), unfinished=True, life=LIFE, held={(): "r"}
    )
    assert [c.outcome for c in result.changes] == [FieldOutcome.HELD]


@pytest.mark.parametrize("life", Life)
def test_the_comparison_carries_the_life_it_is_given(life: Life) -> None:
    result = compare_resource(
        EDGE, None, flat({("a",): 1}), None, unfinished=False, life=life
    )
    assert result.life is life


def test_removing_a_held_resource_is_refused() -> None:
    seen = flat({("a",): 1})
    result = compare_resource(
        EDGE,
        seen,
        None,
        seen,
        unfinished=False,
        life=LIFE,
        held={("a",): "r"},
        retired=True,
    )
    assert (result.action, result.reason) == (Action.REFUSE, RefusalKind.HELD_DELETE)


def test_an_abandoned_create_is_removed() -> None:
    result = compare_resource(
        EDGE, None, None, flat({("a",): 1}), unfinished=True, life=Life.ABANDONED
    )
    assert result == ResourceComparison(
        EDGE,
        Action.REMOVE,
        (FieldChange(("a",), FieldOutcome.APPLY, 1, ABSENT, 1),),
        Life.ABANDONED,
        ABANDONED,
    )


def test_an_object_neither_created_nor_stated_is_left_alone() -> None:
    result = compare_resource(
        EDGE, None, None, flat({("a",): 1}), unfinished=False, life=Life.ABSENT
    )
    assert result.action is Action.NONE


def test_an_abandoned_create_holding_a_path_is_refused() -> None:
    result = compare_resource(
        EDGE,
        None,
        None,
        flat({("a",): 1}),
        unfinished=True,
        life=Life.ABANDONED,
        held={(): "r"},
    )
    assert (result.action, result.reason) == (
        Action.REFUSE,
        RefusalKind.UNFINISHED_HELD_DELETE,
    )


def test_a_field_owned_when_stated_is_not_drift_while_unstated() -> None:
    left = ("rules",)
    desired = Flat({("a",): 1}, frozenset(), frozenset({left}))
    observed = flat({("a",): 1, ("rules", "x"): 2})
    result = compare_resource(
        EDGE, flat({("a",): 1}), desired, observed, unfinished=False, life=LIFE
    )
    assert (result.action, result.changes) == (Action.NONE, ())


@pytest.mark.parametrize("observed", [3, 4, None])
def test_a_field_owned_when_stated_is_released_when_no_longer_stated(
    observed: Json | None,
) -> None:
    desired = Flat({("a",): 1}, frozenset(), frozenset({("rules",)}))
    previous = flat({("a",): 1, ("rules", "x"): 3})
    seen: dict[FieldPath, Json] = {("a",): 1}
    if observed is not None:
        seen["rules", "x"] = observed
    result = compare_resource(
        EDGE, previous, desired, flat(seen), unfinished=False, life=LIFE
    )
    left = ABSENT if observed is None else observed
    assert (result.action, result.changes) == (
        Action.CONVERGED,
        (FieldChange(("rules", "x"), FieldOutcome.RELEASED, 3, ABSENT, left),),
    )


def test_a_field_owned_when_stated_is_compared_while_stated() -> None:
    desired = Flat({("a",): 1, ("rules", "x"): 5}, frozenset(), frozenset())
    previous = flat({("a",): 1, ("rules", "x"): 3})
    observed = flat({("a",): 1, ("rules", "x"): 3})
    result = compare_resource(
        EDGE, previous, desired, observed, unfinished=False, life=LIFE
    )
    assert result.changes == (FieldChange(("rules", "x"), FieldOutcome.APPLY, 3, 5, 3),)


def test_an_unstated_field_not_owned_when_stated_is_drift() -> None:
    observed = flat({("a",): 1, ("vpn", "on"): True})
    result = compare_resource(
        EDGE,
        flat({("a",): 1}),
        flat({("a",): 1}),
        observed,
        unfinished=False,
        life=LIFE,
    )
    assert result.action is Action.DRIFT


@pytest.mark.parametrize("kind", RESOURCES)
@pytest.mark.parametrize("retired", [False, True])
def test_an_abandoned_create_needs_no_retire_entry(
    kind: Kind, *, retired: bool
) -> None:
    result = compare_resource(
        ResourceKey(kind, "old"),
        None,
        None,
        flat({("a",): 1}),
        unfinished=True,
        life=Life.ABANDONED,
        retired=retired,
    )
    reason = None if retired else ABANDONED
    assert (result.action, result.reason) == (Action.REMOVE, reason)


@pytest.mark.parametrize("kind", RESOURCES)
@pytest.mark.parametrize("retired", [False, True])
def test_a_dropped_resource_gone_from_the_vco_is_forgotten_listed_or_not(
    kind: Kind, *, retired: bool
) -> None:
    result = compare_resource(
        ResourceKey(kind, "old"),
        flat({("a",): 1}),
        None,
        None,
        unfinished=False,
        life=Life.GONE,
        retired=retired,
    )
    assert result.action is Action.FORGET


RENAMED_RETIRED: Final = "renamed outside the run to elsewhere; retired, so deleted"
APPLIED: Final = Flat({("name",): "old", ("a",): 1}, frozenset())
EDITED: Final = Flat({("name",): "old", ("a",): 2}, frozenset())
RENAMED: Final = Flat({("name",): "elsewhere", ("a",): 1}, frozenset())
RENAMED_EDITED: Final = Flat({("name",): "elsewhere", ("a",): 2}, frozenset())
REMOVALS: Final = (
    (APPLIED, False, Action.REFUSE, RefusalKind.NOT_RETIRED),
    (APPLIED, True, Action.REMOVE, None),
    (EDITED, False, Action.REFUSE, RefusalKind.NOT_RETIRED),
    (EDITED, True, Action.REFUSE, RefusalKind.RETIRED_CHANGED),
    (RENAMED, False, Action.REFUSE, RefusalKind.NOT_RETIRED),
    (RENAMED, True, Action.REMOVE, RENAMED_RETIRED),
    (RENAMED_EDITED, True, Action.REFUSE, RefusalKind.RETIRED_CHANGED),
)


def test_the_refusal_of_an_unlisted_object_names_both_ways_out() -> None:
    assert RefusalKind.NOT_RETIRED == (
        "no longer in the files; list it in target.yaml under retire to delete it,"
        " or under stop_managing to leave it in the VCO"
    )


@pytest.mark.parametrize("kind", RESOURCES)
@pytest.mark.parametrize(("observed", "retired", "action", "reason"), REMOVALS)
def test_an_object_of_any_kind_is_deleted_only_when_the_retire_list_names_it(
    kind: Kind, observed: Flat, *, retired: bool, action: Action, reason: str | None
) -> None:
    found = compare_resource(
        ResourceKey(kind, "old"),
        APPLIED,
        None,
        observed,
        unfinished=False,
        life=Life.REMOVING,
        retired=retired,
    )
    assert (found.action, found.reason) == (action, reason)
    assert found.refusal is (reason if action is Action.REFUSE else None)


UNRECORDED: Final = (
    "has an ID line but no recorded values, so pyvelo cannot tell what it applied;"
    " take it out of the files and list it under stop_managing in target.yaml"
)


@pytest.mark.parametrize("kind", RESOURCES)
@pytest.mark.parametrize("desired", [None, flat({("a",): 1})], ids=["gone", "stated"])
@pytest.mark.parametrize("retired", [False, True])
def test_an_id_with_nothing_recorded_is_refused(
    kind: Kind, desired: Flat | None, *, retired: bool
) -> None:
    key = ResourceKey(kind, "old")
    found = compare_resource(
        key,
        None,
        desired,
        flat({("a",): 1}),
        unfinished=False,
        life=Life.UNRECORDED,
        retired=retired,
    )
    assert found == ResourceComparison(
        key, Action.REFUSE, (), Life.UNRECORDED, UNRECORDED
    )
