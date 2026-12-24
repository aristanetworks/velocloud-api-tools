from collections import Counter
from dataclasses import replace
from itertools import product
from pathlib import Path
from typing import Final

import pytest
from execute_helpers import run
from fake_vco import FakeVco
from lab_vco import RELEASE
from pyvelo.manage.compare import compare_resource
from pyvelo.manage.flatten import FieldPath, Flat
from pyvelo.manage.life import UNDER_CONSTRUCTION, Life
from pyvelo.manage.lifecycle import (
    Facts,
    Guard,
    Impossible,
    Line,
    Read,
    life_of,
    planned_life,
    scheduled_life,
)
from pyvelo.manage.lives import lives
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.read import read_snapshot
from pyvelo.manage.run_context import reader
from pyvelo.manage.state_store import Store
from pyvelo.manage.store_writes import (
    StepKind,
    StoreWrite,
    after_unsent,
    after_verify,
    before_send,
    unstepped,
)
from schedule_documents import DOCS
from state_helpers import stored

EDGE: Final = ResourceKey("Edge", "branch-1")
SOME: Final = Flat({("a",): 1}, frozenset())
EVERY: Final = tuple(
    Facts(*values)
    for values in product(
        (False, True), Read, Line, (False, True), (False, True), Guard, (False, True)
    )
)
UNFINISHED: Final = frozenset(
    {Life.UNREAD, Life.BUILDING, Life.GUARDED, Life.ABANDONED, Life.LOST}
)
STANDS_FOR: Final = {
    Life.UNREAD: Life.BUILDING,
    Life.LOST: Life.TO_CREATE,
    Life.RENAMED: Life.RECORDED,
    Life.STUCK: Life.RECORDED,
}
N, R, RN, RP = Read.NOT_READ, Read.READ, Read.RENAMED, Read.REPLACED

LIVES: Final = (
    ((False, N, Line.NONE, False, False, Guard.NONE, False), Life.ABSENT),
    ((False, R, Line.NONE, False, False, Guard.NONE, False), Life.FOREIGN),
    ((True, R, Line.NONE, False, False, Guard.NONE, False), Life.NOT_OURS),
    ((True, N, Line.NONE, False, False, Guard.NONE, False), Life.TO_CREATE),
    ((True, N, Line.NONE, False, False, Guard.DIFFERS, False), Life.TO_CREATE),
    ((True, R, Line.PENDING, False, False, Guard.NONE, False), Life.PENDING),
    ((True, R, Line.ID, False, True, Guard.NONE, False), Life.UNREAD),
    ((True, R, Line.ID, False, True, Guard.PASSES, False), Life.BUILDING),
    ((True, R, Line.ID, False, True, Guard.DIFFERS, False), Life.GUARDED),
    ((False, R, Line.ID, False, True, Guard.DIFFERS, False), Life.GUARDED),
    ((True, N, Line.ID, False, True, Guard.DIFFERS, False), Life.GUARDED),
    ((True, R, Line.ID, False, True, Guard.DIFFERS, True), Life.GUARDED),
    ((True, R, Line.ID, True, False, Guard.NONE, True), Life.WAITING),
    ((True, N, Line.NONE, False, False, Guard.NONE, True), Life.WAITING),
    ((False, R, Line.ID, False, True, Guard.NONE, False), Life.ABANDONED),
    ((False, R, Line.ID, False, True, Guard.PASSES, False), Life.ABANDONED),
    ((False, N, Line.ID, True, False, Guard.NONE, False), Life.GONE),
    ((False, N, Line.ID, False, True, Guard.DIFFERS, False), Life.GONE),
    ((True, R, Line.ID, True, False, Guard.NONE, False), Life.RECORDED),
    ((True, R, Line.ID, True, False, Guard.DIFFERS, False), Life.RECORDED),
    ((True, N, Line.ID, True, False, Guard.NONE, False), Life.MISSING),
    ((False, R, Line.ID, True, False, Guard.NONE, False), Life.REMOVING),
    ((True, N, Line.ID, False, True, Guard.NONE, False), Life.LOST),
    ((True, N, Line.ID, False, True, Guard.PASSES, False), Life.LOST),
    (
        (True, R, Line.PENDING, True, False, Guard.NONE, False),
        "a pending create with a recorded state",
    ),
    (
        (True, R, Line.PENDING, False, False, Guard.PASSES, False),
        "a pending create with a building file",
    ),
    (
        (True, R, Line.NONE, True, False, Guard.NONE, False),
        "a recorded state with no ID line",
    ),
    ((False, R, Line.NONE, False, False, Guard.NONE, True), "waits, but is not stated"),
    ((True, RN, Line.ID, True, False, Guard.NONE, False), Life.RENAMED),
    ((True, RN, Line.ID, False, True, Guard.NONE, False), Life.GUARDED),
    ((True, RN, Line.ID, False, True, Guard.PASSES, False), Life.GUARDED),
    ((False, RN, Line.ID, False, True, Guard.NONE, False), Life.GUARDED),
    ((False, RN, Line.ID, True, False, Guard.NONE, False), Life.REMOVING),
    ((True, RN, Line.ID, True, False, Guard.NONE, True), Life.WAITING),
    ((True, RP, Line.ID, True, False, Guard.NONE, False), Life.REPLACED),
    ((True, RP, Line.ID, False, True, Guard.PASSES, False), Life.REPLACED),
    ((False, RP, Line.ID, False, True, Guard.NONE, False), Life.REPLACED),
    ((True, RP, Line.ID, True, False, Guard.NONE, True), Life.REPLACED),
    ((False, R, Line.ID, False, False, Guard.NONE, False), Life.UNRECORDED),
    ((True, R, Line.ID, False, False, Guard.NONE, False), Life.UNRECORDED),
    ((True, R, Line.ID, False, False, Guard.NONE, True), Life.UNRECORDED),
    ((True, R, Line.ID, False, False, Guard.DIFFERS, False), Life.UNRECORDED),
    ((False, RN, Line.ID, False, False, Guard.NONE, False), Life.UNRECORDED),
    ((True, RN, Line.ID, False, False, Guard.NONE, False), Life.UNRECORDED),
    ((False, RP, Line.ID, False, False, Guard.NONE, False), Life.REPLACED),
    ((False, N, Line.ID, False, False, Guard.NONE, False), Life.GONE),
    ((True, N, Line.ID, False, False, Guard.NONE, False), Life.LOST),
    (
        (True, R, Line.NONE, False, True, Guard.NONE, False),
        "an unfinished create with no ID",
    ),
    (
        (True, R, Line.PENDING, False, True, Guard.NONE, False),
        "an unfinished create with no ID",
    ),
    (
        (True, R, Line.ID, True, True, Guard.NONE, False),
        "an unfinished create with a recorded state",
    ),
    (
        (True, RN, Line.NONE, False, False, Guard.NONE, False),
        "a reading by recorded ID with no ID line",
    ),
    (
        (True, RP, Line.PENDING, False, False, Guard.NONE, False),
        "a reading by recorded ID with no ID line",
    ),
)


def outcome(facts: Facts) -> Life | str:
    found = life_of(facts)
    return found.reason if isinstance(found, Impossible) else found


@pytest.mark.parametrize(("inputs", "expected"), LIVES)
def test_each_row_gives_its_life(
    inputs: tuple[bool, Read, Line, bool, bool, Guard, bool], expected: Life | str
) -> None:
    assert outcome(Facts(*inputs)) == expected


def test_every_input_has_one_life_or_is_impossible() -> None:
    found = Counter(outcome(facts) for facts in EVERY)
    assert set(Life) - {Life.STUCK} <= found.keys()


HELD: Final = frozenset({("prefixes",)})
OTHER: Final = frozenset({("name",)})
SCHEDULED: Final = (
    (Life.RECORDED, HELD, frozenset(), Life.STUCK),
    (Life.RECORDED, HELD, OTHER, Life.STUCK),
    (Life.RENAMED, HELD, frozenset(), Life.STUCK),
    (Life.RECORDED, HELD, HELD | OTHER, Life.RECORDED),
    (Life.RECORDED, frozenset(), OTHER, Life.RECORDED),
    (Life.RECORDED, frozenset(), frozenset(), Life.RECORDED),
    (Life.RECORDED, HELD, None, Life.STUCK),
    (Life.BUILDING, HELD, None, Life.STUCK),
    (Life.UNREAD, HELD, None, Life.STUCK),
    (Life.BUILDING, HELD, frozenset(), Life.BUILDING),
    (Life.BUILDING, frozenset(), None, Life.BUILDING),
    (Life.MISSING, HELD, frozenset(), Life.MISSING),
)


@pytest.mark.parametrize(("life", "held", "stepped", "expected"), SCHEDULED)
def test_a_resource_with_a_held_field_that_no_step_settles_is_stuck(
    life: Life,
    held: frozenset[FieldPath],
    stepped: frozenset[FieldPath] | None,
    expected: Life,
) -> None:
    assert scheduled_life(life, held=held, stepped=stepped) is expected


def test_the_named_sets_are_the_lives_of_an_unfinished_create() -> None:
    unfinished = {
        life_of(f)
        for f in EVERY
        if f.unfinished and f.line is Line.ID and not f.recorded and not f.waits
    } - {Life.GONE, Life.REPLACED}
    assert unfinished == UNFINISHED
    assert UNFINISHED - {Life.GUARDED, Life.ABANDONED} | {Life.TO_CREATE} == (
        UNDER_CONSTRUCTION
    )


def test_only_an_unfinished_create_is_abandoned_or_being_built() -> None:
    ids_alone = [
        f for f in EVERY if f.line is Line.ID and not f.recorded and not f.unfinished
    ]
    lives = {life_of(f) for f in ids_alone if f.read in {R, RN}}
    assert {life for life in lives if isinstance(life, Life)} == {Life.UNRECORDED}
    unread = {life_of(f) for f in ids_alone if f.read is N}
    assert not unread & {Life.ABANDONED, Life.BUILDING, Life.UNREAD, Life.GUARDED}


def test_a_stated_resource_that_waits_is_waiting_unless_pending_or_guarded() -> None:
    found = {life_of(f) for f in EVERY if f.waits and f.stated}
    assert found - {Life.WAITING} <= {
        Life.PENDING,
        Life.GUARDED,
        Life.REPLACED,
        Life.UNRECORDED,
    } | {life for life in found if isinstance(life, Impossible)}


POSSIBLE: Final = tuple(f for f in EVERY if isinstance(life_of(f), Life))


@pytest.mark.parametrize("facts", POSSIBLE)
def test_the_comparison_and_the_recorder_see_the_life_the_table_gives(
    facts: Facts,
) -> None:
    life = life_of(facts)
    assert isinstance(life, Life)
    comparison = compare_resource(
        EDGE,
        SOME if facts.recorded else None,
        SOME if facts.stated else None,
        None if facts.read is Read.NOT_READ else SOME,
        unfinished=facts.unfinished,
        life=life,
    )
    assert comparison.life is life
    recorded_as = Life.BUILDING if life is Life.GUARDED else life
    assert planned_life(comparison, recorded=facts.recorded) is recorded_as


@pytest.mark.parametrize(
    "facts", [f for f in POSSIBLE if f.waits or f.guard is Guard.DIFFERS]
)
def test_a_wait_or_a_guard_verdict_leaves_the_life_the_plan_compares(
    facts: Facts,
) -> None:
    plain = replace(facts, guard=Guard.NONE, waits=False)
    assert life_of(plain) is not Life.WAITING
    assert life_of(plain) is not Life.GUARDED or facts.read is Read.RENAMED


def test_a_resource_the_plan_leaves_out_is_unchanged() -> None:
    assert planned_life(None, recorded=True) is Life.RECORDED
    assert planned_life(None, recorded=False) is Life.ABSENT


@pytest.mark.parametrize(("life", "standing_in"), STANDS_FOR.items())
def test_a_stand_in_life_gets_every_store_write_of_the_life_it_stands_for(
    life: Life, standing_in: Life
) -> None:
    for kind, last in product(StepKind, (False, True)):
        assert after_verify(life, kind, last=last) == after_verify(
            standing_in, kind, last=last
        )
    for kind in StepKind:
        assert before_send(life, kind) == before_send(standing_in, kind)
        assert after_unsent(life, kind) == after_unsent(standing_in, kind)
    for changes, settled in product((False, True), (False, True)):
        assert unstepped(life, changes=changes, settled=settled) == unstepped(
            standing_in, changes=changes, settled=settled
        )


C, K, W, D = StepKind.CREATE, StepKind.CALL, StepKind.WRITE, StepKind.DELETE
B = StepKind.IN_BETWEEN
AFTER_VERIFY: Final = (
    (Life.TO_CREATE, C, False, StoreWrite.NOTHING),
    (Life.TO_CREATE, C, True, StoreWrite.RECORD_WHOLE),
    (Life.BUILDING, K, False, StoreWrite.NOTHING),
    (Life.BUILDING, W, False, StoreWrite.NOTHING),
    (Life.BUILDING, W, True, StoreWrite.RECORD_WHOLE),
    (Life.RECORDED, K, False, StoreWrite.RECORD_CHANGES),
    (Life.RECORDED, W, False, StoreWrite.RECORD_CHANGES),
    (Life.RECORDED, B, False, StoreWrite.RECORD_CHANGES),
    (Life.RECORDED, W, True, StoreWrite.RECORD_AFTER),
    (Life.ABANDONED, D, True, StoreWrite.FORGET),
    (Life.REMOVING, D, True, StoreWrite.FORGET),
    (Life.RECORDED, C, False, "a create is planned only for a resource with no state"),
    (Life.BUILDING, D, True, StoreWrite.FORGET),
    (Life.RECORDED, D, False, StoreWrite.FORGET),
    (Life.REMOVING, W, True, "a resource no longer stated gets only its delete"),
    (Life.GUARDED, W, True, "no step is scheduled for it"),
    (Life.MISSING, W, True, "no step is scheduled for it"),
)


@pytest.mark.parametrize(("life", "kind", "last", "expected"), AFTER_VERIFY)
def test_a_verified_step_writes_its_cell(
    life: Life, kind: StepKind, *, last: bool, expected: StoreWrite | str
) -> None:
    found = after_verify(life, kind, last=last)
    assert (found.reason if isinstance(found, Impossible) else found) == expected


BEFORE_SEND: Final = (
    (Life.TO_CREATE, C, StoreWrite.PENDING),
    (Life.LOST, C, StoreWrite.PENDING),
    (Life.TO_CREATE, W, StoreWrite.MARK_SENDING),
    (Life.BUILDING, K, StoreWrite.MARK_SENDING),
    (Life.UNREAD, W, StoreWrite.MARK_SENDING),
    (Life.BUILDING, D, StoreWrite.NOTHING),
    (Life.RECORDED, W, StoreWrite.NOTHING),
    (Life.RECORDED, B, StoreWrite.MARK_SENDING),
    (Life.BUILDING, B, StoreWrite.MARK_SENDING),
    (Life.RECORDED, K, StoreWrite.NOTHING),
    (Life.REMOVING, D, StoreWrite.NOTHING),
    (Life.RECORDED, C, "a create is planned only for a resource with no state"),
)


@pytest.mark.parametrize(("life", "kind", "expected"), BEFORE_SEND)
def test_a_step_about_to_be_sent_writes_its_cell(
    life: Life, kind: StepKind, expected: StoreWrite | str
) -> None:
    found = before_send(life, kind)
    assert (found.reason if isinstance(found, Impossible) else found) == expected


UNSENT: Final = (
    (Life.TO_CREATE, C, StoreWrite.DROP_LINE),
    (Life.TO_CREATE, W, StoreWrite.NOTHING),
    (Life.BUILDING, K, StoreWrite.NOTHING),
    (Life.BUILDING, B, StoreWrite.NOTHING),
    (Life.RECORDED, B, StoreWrite.DROP_MARK),
    (Life.RECORDED, W, StoreWrite.NOTHING),
    (Life.RECORDED, C, "a create is planned only for a resource with no state"),
)


@pytest.mark.parametrize(("life", "kind", "expected"), UNSENT)
def test_a_step_that_sent_nothing_writes_its_cell(
    life: Life, kind: StepKind, expected: StoreWrite | str
) -> None:
    found = after_unsent(life, kind)
    assert (found.reason if isinstance(found, Impossible) else found) == expected


UNSTEPPED: Final = (
    (Life.BUILDING, False, False, StoreWrite.RECORD_WHOLE),
    (Life.BUILDING, True, True, StoreWrite.RECORD_AFTER),
    (Life.BUILDING, True, False, StoreWrite.NOTHING),
    (Life.RECORDED, True, True, StoreWrite.RECORD_AFTER),
    (Life.RECORDED, True, False, StoreWrite.NOTHING),
    (Life.MISSING, False, False, StoreWrite.NOTHING),
    (Life.REMOVING, True, True, StoreWrite.NOTHING),
    (Life.GONE, False, False, "forgotten before planning; never planned"),
)


@pytest.mark.parametrize(("life", "changes", "settled", "expected"), UNSTEPPED)
def test_a_resource_with_no_steps_gets_its_cell(
    life: Life, *, changes: bool, settled: bool, expected: StoreWrite | str
) -> None:
    found = unstepped(life, changes=changes, settled=settled)
    assert (found.reason if isinstance(found, Impossible) else found) == expected


@pytest.mark.parametrize("k", range(1, 22))
async def test_after_any_verified_step_each_resource_is_built_recorded_or_to_create(
    k: int, tmp_path: Path
) -> None:
    fake = FakeVco()
    _ = await run(fake, DOCS, tmp_path, limit=k)
    state = stored(tmp_path)
    found_snapshot = await reader(
        fake.client(), DOCS, Store(state), release=RELEASE, renaming={}
    )()
    seen = read_snapshot(found_snapshot)
    found = lives(state, DOCS, seen, found_snapshot).by_key
    expected = {
        key: Life.RECORDED
        if key in state.previous
        else Life.BUILDING
        if key in state.ids
        else Life.TO_CREATE
        for key, _ in DOCS.resources()
    }
    assert found == expected


RESUMES: Final = (
    (
        Life.TO_CREATE,
        "test_execute_pending",
        "test_a_create_that_sent_nothing_creates_again",
    ),
    (
        Life.BUILDING,
        "test_execute_pending",
        "test_a_lost_create_answer_is_claimed_on_resume",
    ),
    (
        Life.ABANDONED,
        "test_execute_pending",
        "test_a_pending_create_no_longer_in_the_files_is_deleted_when_retired",
    ),
    (
        Life.UNREAD,
        "test_execute_resume",
        "test_u1_resumes_after_a_failed_read_following_a_create",
    ),
    (Life.BUILDING, "test_execute_resume", "test_u1_resumes_after_every_step"),
    (Life.RECORDED, "test_execute_resume", "test_u1_resumes_after_every_step"),
    (
        Life.GUARDED,
        "test_execute_guard",
        "test_a_new_profile_changed_outside_the_run_is_refused",
    ),
    (
        Life.BUILDING,
        "test_execute_guard",
        "test_a_lost_write_answer_does_not_trip_the_guard",
    ),
    (
        Life.BUILDING,
        "test_run",
        "test_an_outside_edit_equal_to_the_step_in_flight_is_accepted",
    ),
    (
        Life.GUARDED,
        "test_execute_guard",
        "test_an_outside_edit_under_a_lost_write_is_refused",
    ),
    (
        Life.BUILDING,
        "test_execute_guard",
        "test_a_lost_profile_write_resumes_when_the_edges_reading_is_unaffected",
    ),
    (
        Life.GONE,
        "test_execute_pending",
        "test_a_lost_delete_of_a_create_no_longer_in_the_files_is_finished",
    ),
    (
        Life.GUARDED,
        "test_run",
        "test_a_hub_edited_while_building_is_guarded_and_left_alone",
    ),
)


FOLLOWED_RENAMES: Final = (
    (
        "a referrer of a renamed object reads no drift of its own",
        "test_run_followed_names",
        "test_referrers_of_objects_renamed_outside_read_no_drift_of_their_own",
    ),
    (
        "a renamed profile retired with its edges is deleted with them",
        "test_run_outside_edits",
        "test_retiring_a_profile_renamed_outside_with_its_edges_deletes_them",
    ),
    (
        "renamed outside onto a name the files give another resource: refused",
        "test_run_followed_names",
        "test_a_rename_outside_onto_a_name_the_files_give_another_resource_is_refused",
    ),
    (
        "two recorded objects swap names outside: each replaced, refused",
        "test_run_followed_names",
        "test_two_recorded_objects_that_swap_names_outside_refuse_the_run",
    ),
    (
        "renamed outside and differently in the files: refused",
        "test_run_followed_names",
        "test_a_rename_outside_that_differs_from_the_files_rename_is_refused",
    ),
)


PLANNING_ONLY: Final = (
    (
        "a planning-only run works out claims, forgets and renames without writing",
        "test_plan_run",
        "test_planning_a_rename_in_the_files_leaves_the_given_state_unchanged",
    ),
)


SELECTIONS: Final = (
    (
        "a selection that names nothing to settle is refused, naming each",
        "test_selection",
        "test_a_selection_naming_nothing_to_settle_is_refused_naming_each",
    ),
    (
        "adopting a resource guarded while being built is refused",
        "test_selection",
        "test_adopting_a_resource_guarded_while_being_built_is_refused",
    ),
    (
        "adopting or rolling back a resource renamed while being built is refused",
        "test_selection",
        "test_a_resource_renamed_while_being_built_is_refused_by_both_verbs",
    ),
    (
        "adopting a retired resource changed in the VCO is refused",
        "test_selection",
        "test_adopting_a_retired_resource_changed_in_the_vco_is_refused",
    ),
)


ROLL_BACKS: Final = (
    (
        "rolling back a guarded resource builds it from the files",
        "test_rollback",
        "test_rolling_back_a_guarded_resource_builds_it_from_the_files",
    ),
    (
        "rolling back drift writes the files' value back",
        "test_rollback",
        "test_rolling_back_drift_writes_the_files_value_back",
    ),
    (
        "rolling back a rename made in the VCO renames it back by its ID",
        "test_rollback",
        "test_rolling_back_a_rename_made_in_the_vco_renames_it_back_by_its_id",
    ),
    (
        "rolling back a conflict applies the files' value",
        "test_rollback",
        "test_rolling_back_a_conflict_applies_the_files_value",
    ),
    (
        "rolling back a retired resource changed in the VCO deletes it",
        "test_rollback",
        "test_rolling_back_a_retired_resource_changed_in_the_vco_deletes_it",
    ),
    (
        "rolling back a resource renamed while being built stays refused",
        "test_rollback",
        "test_rolling_back_a_resource_renamed_while_built_is_refused_for_now",
    ),
    (
        "a refused roll back leaves the building files as they were",
        "test_rollback",
        "test_a_roll_back_of_a_guarded_resource_refused_by_a_conflict_writes_nothing",
    ),
)


ADOPTS: Final = (
    (
        "adopting drift writes the VCO's value into the files",
        "test_adopt",
        "test_adopting_drift_writes_the_vcos_value_into_the_files",
    ),
    (
        "adopting a conflict writes the VCO's value over the files' own change",
        "test_adopt",
        "test_adopting_a_conflict_writes_the_vcos_value_over_the_files_change",
    ),
    (
        "adopting a rename made in the VCO moves the file and rewrites references",
        "test_adopt",
        "test_adopting_a_rename_made_in_the_vco_moves_the_file_and_its_references",
    ),
)


def test_every_test_named_for_a_life_or_a_followed_rename_exists() -> None:
    here = Path(__file__).parent
    named = (
        *RESUMES,
        *FOLLOWED_RENAMES,
        *PLANNING_ONLY,
        *SELECTIONS,
        *ROLL_BACKS,
        *ADOPTS,
    )
    for _, module, name in named:
        assert f"def {name}(" in (here / f"{module}.py").read_text()
