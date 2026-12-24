import math
import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Final, NamedTuple, final

import pytest
from execute_helpers import U1, record_all, run, run_on
from fake_vco import FakeVco
from lab_stages import SPOKE_EDGES_STAGE
from lab_vco import LOGICAL_ID, OTHER_LOGICAL_ID
from pyvelo.core.json import Json
from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.state import (
    EMPTY,
    Building,
    ModuleKey,
    Sending,
    State,
    StateError,
    StateSaveError,
    same_state,
)
from pyvelo.manage.state_store import Store
from schedule_documents import DOCS, with_guest_lease, with_profile
from schedule_helpers import GROUP, HUB, SPOKE
from state_helpers import (
    HELD_EDGE,
    HELD_EDGE_ID,
    NEW,
    ON,
    STEP,
    STORES,
    Act,
    OpenStore,
    assigned,
    fill,
    flat,
    hold,
    owned,
    stored,
    unfinished,
)

EDGE: Final = ResourceKey("Edge", "ut1-spoke-1")
OTHER_PROFILE: Final = ResourceKey("Profile", "ut1-other")


@pytest.fixture(params=STORES.values(), ids=[*STORES])
def store(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Store]:
    opened: OpenStore = request.param
    with opened(tmp_path) as made:
        yield made


def test_a_create_goes_from_pending_to_an_id(store: Store) -> None:
    store.set_pending(GROUP)
    assert store.state == owned(State(None, {}, frozenset({GROUP}), {}, {}))
    assert store.id_lines() == {GROUP: None}
    store.set_id(GROUP, 7)
    assert store.state == unfinished(State(None, {GROUP: 7}, frozenset(), {}, {}))
    assert store.id_lines() == {GROUP: 7}


CLAIMED: Final = replace(
    unfinished(State(None, {SPOKE: 1}, frozenset(), {}, {})),
    claimed=frozenset({SPOKE}),
)


def test_an_id_found_by_name_marks_a_pending_create_claimed(store: Store) -> None:
    store.set_pending(SPOKE)
    store.claim(SPOKE, 1)
    assert store.state == CLAIMED
    store.set_id(SPOKE, 1)
    assert store.state == CLAIMED


def test_a_rename_keeps_a_create_claimed(store: Store) -> None:
    store.claim(SPOKE, 1)
    store.rename(SPOKE, NEW, {})
    assert (store.state.unfinished, store.state.claimed) == ({NEW}, {NEW})


@pytest.mark.parametrize(
    "act", [lambda s: s.record(SPOKE, flat({})), lambda s: s.forget(SPOKE)]
)
def test_recording_or_forgetting_ends_a_claim(store: Store, act: Act) -> None:
    store.claim(SPOKE, 1)
    act(store)
    assert (store.state.unfinished, store.state.claimed) == (frozenset(), frozenset())


def test_a_claim_leaves_a_recorded_resource_finished(store: Store) -> None:
    store.set_id(SPOKE, 1)
    store.record(SPOKE, flat({}))
    store.claim(SPOKE, 1)
    assert (store.state.unfinished, store.state.claimed) == (frozenset(), frozenset())


def test_a_dropped_create_leaves_nothing(store: Store) -> None:
    store.set_pending(GROUP)
    store.write_building(GROUP, STEP)
    store.drop_pending(GROUP)
    assert store.state == owned(EMPTY)


def test_dropping_a_create_keeps_a_known_id(store: Store) -> None:
    store.set_id(GROUP, 7)
    store.drop_pending(GROUP)
    assert store.state == unfinished(State(None, {GROUP: 7}, frozenset(), {}, {}))


def test_recording_values_ends_the_building(store: Store) -> None:
    store.set_id(SPOKE, 1)
    store.write_building(SPOKE, STEP)
    store.record(SPOKE, flat({("a",): 2}))
    assert store.state == owned(
        State(None, {SPOKE: 1}, frozenset(), {SPOKE: flat({("a",): 2})}, {})
    )


def test_a_completion_and_a_commit_are_held(store: Store) -> None:
    store.set_id(SPOKE, 1)
    store.set_completed(ModuleKey(SPOKE, "QOS"), ON)
    store.set_applied("abc")
    held = unfinished(
        State("abc", {SPOKE: 1}, frozenset(), {}, {}, {ModuleKey(SPOKE, "QOS"): ON})
    )
    assert store.state == held
    assert held.contents() == replace(held, applied=None, enterprise=None)


def test_an_empty_commit_is_held(store: Store) -> None:
    store.set_applied("")
    assert store.state == replace(owned(EMPTY), applied="")


def test_forget_leaves_nothing_of_the_resource(store: Store) -> None:
    fill(store)
    store.forget(SPOKE)
    values = flat({("a",): 1})
    assert store.state == owned(
        State(
            None,
            {HUB: 2, HELD_EDGE: HELD_EDGE_ID},
            frozenset(),
            {HUB: values, HELD_EDGE: values},
            {HUB: STEP, HELD_EDGE: STEP},
            {ModuleKey(HUB, "QOS"): ON},
        )
    )


def test_a_rename_moves_everything_and_rewrites_its_referrers(store: Store) -> None:
    fill(store)
    rewritten = flat({("profile",): NEW.name})
    store.rename(SPOKE, NEW, {HELD_EDGE: rewritten})
    values = flat({("a",): 1})
    assert store.state == owned(
        State(
            None,
            {NEW: 1, HUB: 2, HELD_EDGE: HELD_EDGE_ID},
            frozenset(),
            {NEW: values, HUB: values, HELD_EDGE: rewritten},
            {NEW: STEP, HUB: STEP, HELD_EDGE: STEP},
            {ModuleKey(NEW, "QOS"): ON, ModuleKey(HUB, "QOS"): ON},
        )
    )


def test_a_rename_keeps_a_create_unfinished(store: Store) -> None:
    store.set_id(SPOKE, 1)
    store.rename(SPOKE, NEW, {})
    assert store.state == unfinished(State(None, {NEW: 1}, frozenset(), {}, {}))


def test_forgetting_an_unfinished_create_leaves_nothing(store: Store) -> None:
    store.set_id(SPOKE, 1)
    store.forget(SPOKE)
    assert store.state == owned(EMPTY)


def test_values_a_rename_records_finish_a_create(store: Store) -> None:
    store.set_id(SPOKE, 1)
    store.set_id(EDGE, 2)
    store.rename(SPOKE, NEW, {EDGE: flat({("profile",): NEW.name})})
    assert store.state.unfinished == {NEW}


def test_a_repeated_id_leaves_a_recorded_resource_finished(store: Store) -> None:
    store.set_id(SPOKE, 1)
    store.record(SPOKE, flat({}))
    for number in (1, 2):
        store.set_id(SPOKE, number)
        assert store.state.unfinished == frozenset()


def test_an_id_for_a_pending_create_with_values_is_not_unfinished(store: Store) -> None:
    store.set_pending(SPOKE)
    store.record(SPOKE, flat({}))
    store.set_id(SPOKE, 1)
    assert store.state.unfinished == frozenset()


def test_a_repeated_id_does_not_mark_a_line_added_by_hand() -> None:
    held = owned(State(None, {SPOKE: 1}, frozenset(), {}, {}))
    store = Store(held)
    store.set_id(SPOKE, 1)
    assert store.state == held


def test_a_create_is_finished_in_the_save_of_its_values() -> None:
    layer = RecordingLayer()
    store = assigned(Store(layer=layer))
    store.set_id(SPOKE, 1)
    layer.saves.clear()
    store.record(SPOKE, flat({("a",): 1}))
    ((before, after),) = layer.saves
    assert (before.unfinished, after.unfinished) == ({SPOKE}, frozenset())
    assert after.previous.keys() == {SPOKE}


def test_a_rename_moves_a_pending_create(store: Store) -> None:
    store.set_pending(SPOKE)
    store.rename(SPOKE, NEW, {})
    assert store.state == owned(State(None, {}, frozenset({NEW}), {}, {}))


def started_from(state: State) -> Act:
    def start(_store: Store) -> None:
        _ = Store(state)

    return start


REFUSED: Final[Mapping[str, tuple[Act, str]]] = {
    "an assignment to another enterprise": (
        lambda s: s.assign_enterprise(OTHER_LOGICAL_ID),
        "this state belongs to another enterprise; to configure this one, ",
    ),
    "a start with contents and no enterprise": (
        started_from(State(None, {SPOKE: 1}, frozenset(), {}, {})),
        "the state has contents, but no enterprise is assigned to it",
    ),
    "values with no ID": (
        lambda s: s.record(EDGE, flat({})),
        "Edge ut1-spoke-1: no ID line",
    ),
    "building with no ID": (
        lambda s: s.write_building(EDGE, Building({})),
        "Edge ut1-spoke-1: no ID line",
    ),
    "completion with no ID": (
        lambda s: s.set_completed(ModuleKey(OTHER_PROFILE, "QOS"), ON),
        "no ID line",
    ),
    "completion of an edge": (
        lambda s: s.set_completed(ModuleKey(HELD_EDGE, "QOS"), ON),
        "only a profile's modules are completed",
    ),
    "a completion with an empty release": (
        lambda s: s.set_completed(ModuleKey(SPOKE, "QOS"), ON._replace(release="")),
        "the release '' cannot be stored",
    ),
    "a lone surrogate in a release": (
        lambda s: s.set_completed(
            ModuleKey(SPOKE, "QOS"), ON._replace(release="\ud800")
        ),
        "cannot be stored",
    ),
    "a pending create of a resource with an ID": (
        lambda s: s.set_pending(SPOKE),
        "Profile ut1-spoke: a create is pending, but it has the ID 1",
    ),
    "a start with an ID and a pending create": (
        started_from(owned(State(None, {SPOKE: 1}, frozenset({SPOKE}), {}, {}))),
        "Profile ut1-spoke: a create is pending, but it has the ID 1",
    ),
    "a start with an unfinished create and no ID": (
        started_from(unfinished(State(None, {}, frozenset({SPOKE}), {}, {}), SPOKE)),
        "Profile ut1-spoke: marked unfinished or claimed, but it has no ID",
    ),
    "a start with an unfinished create and values": (
        started_from(
            unfinished(State(None, {SPOKE: 1}, frozenset(), {SPOKE: flat({})}, {}))
        ),
        "Profile ut1-spoke: marked unfinished or claimed, but it has recorded values",
    ),
    "a start with a claimed create that is finished": (
        started_from(replace(CLAIMED, unfinished=frozenset())),
        "Profile ut1-spoke: claimed, but it is not unfinished",
    ),
    "a start with one ID twice": (
        started_from(owned(State(None, {SPOKE: 1, HUB: 1}, frozenset(), {}, {}))),
        "Profile ut1-hub: 1 is already the ID of Profile ut1-spoke",
    ),
    "a start with an ID for an empty name": (
        started_from(
            owned(State(None, {ResourceKey("Edge", ""): 5}, frozenset(), {}, {}))
        ),
        "Edge '': the name cannot be stored: it is empty",
    ),
    "a start with a pending create of an overlong name": (
        started_from(
            owned(
                State(None, {}, frozenset({ResourceKey("Profile", "a" * 1000)}), {}, {})
            )
        ),
        "the name cannot be stored",
    ),
    "a start with a boolean ID": (
        started_from(owned(State(None, {EDGE: True}, frozenset(), {}, {}))),
        "Edge ut1-spoke-1: True is not an ID",
    ),
    "a start with values and no ID": (
        started_from(owned(State(None, {}, frozenset(), {EDGE: flat({})}, {}))),
        "Edge ut1-spoke-1: no ID line",
    ),
    "a start with a building and no ID": (
        started_from(owned(State(None, {}, frozenset(), {}, {EDGE: STEP}))),
        "Edge ut1-spoke-1: no ID line",
    ),
    "a start with a completion and no ID": (
        started_from(
            owned(State(None, {}, frozenset(), {}, {}, {ModuleKey(SPOKE, "QOS"): ON}))
        ),
        "Profile ut1-spoke: no ID line",
    ),
    "a start with a completion of an edge": (
        started_from(
            owned(
                State(
                    None, {EDGE: 1}, frozenset(), {}, {}, {ModuleKey(EDGE, "QOS"): ON}
                )
            )
        ),
        "only a profile's modules are completed",
    ),
    "a pending create with an empty name": (
        lambda s: s.set_pending(ResourceKey("Edge", "")),
        "Edge '': the name cannot be stored: it is empty",
    ),
    "an ID for an empty name": (
        lambda s: s.set_id(ResourceKey("Edge", ""), 5),
        "Edge '': the name cannot be stored: it is empty",
    ),
    "rename to an empty name": (
        lambda s: s.rename(SPOKE, ResourceKey("Profile", ""), {}),
        "Profile '': the name cannot be stored: it is empty",
    ),
    "an ID another holds": (
        lambda s: s.set_id(EDGE, HELD_EDGE_ID),
        "already the ID of Edge",
    ),
    "a boolean ID": (lambda s: s.set_id(EDGE, vco_id=True), "not an ID"),
    "not a number": (
        lambda s: s.record(SPOKE, flat({("a",): math.nan})),
        "cannot be stored",
    ),
    "an infinity": (
        lambda s: s.record(SPOKE, flat({("a",): math.inf})),
        "cannot be stored",
    ),
    "a lone surrogate": (
        lambda s: s.record(SPOKE, flat({("a",): "\ud800"})),
        "cannot be stored",
    ),
    "a lone surrogate inside a value": (
        lambda s: s.record(SPOKE, flat({("a",): [{"\ud800": 1}]})),
        "cannot be stored",
    ),
    "a lone surrogate in a path": (
        lambda s: s.record(SPOKE, flat({("a", "\ud800"): 1})),
        "cannot be stored",
    ),
    "a lone surrogate in a name": (
        lambda s: s.set_pending(ResourceKey("Edge", "\ud800")),
        "cannot be stored",
    ),
    "a lone surrogate in a commit": (
        lambda s: s.set_applied("\ud800"),
        "cannot be stored",
    ),
    "a path part that is no text": (
        lambda s: s.record(SPOKE, flat({("a", 1): 1})),  # pyright: ignore[reportArgumentType]  # the refusal under test
        "cannot be stored",
    ),
    "a path over the longest key": (
        lambda s: s.record(SPOKE, flat({("a" * 1023,): 1})),
        "cannot be stored",
    ),
    "a path over the longest key once escaped": (
        lambda s: s.record(SPOKE, flat({('"' * 255,): 1})),
        "cannot be stored",
    ),
    "a map key over the longest key": (
        lambda s: s.record(SPOKE, flat({("a",): [{"b": {"a" * 1023: 1}}]})),
        "cannot be stored",
    ),
    "a map key over the longest key once escaped": (
        lambda s: s.record(SPOKE, flat({("a",): {'"' * 512: 1}})),
        "cannot be stored",
    ),
    "a name over the longest key": (
        lambda s: s.set_pending(ResourceKey("Profile", "a" * 1000)),
        "cannot be stored",
    ),
    "a reading that cannot be stored": (
        lambda s: s.write_building(SPOKE, Building({("a",): math.nan})),
        "cannot be stored",
    ),
    "a sent value that cannot be stored": (
        lambda s: s.write_building(
            SPOKE, Building({}, Sending(frozenset(), {("a",): math.nan}))
        ),
        "cannot be stored",
    ),
    "a sent field that cannot be stored": (
        lambda s: s.write_building(
            SPOKE, Building({}, Sending(frozenset({("\ud800",)}), {}))
        ),
        "cannot be stored",
    ),
    "rename to another kind": (
        lambda s: s.rename(SPOKE, EDGE, {}),
        "Profile ut1-spoke cannot become Edge ut1-spoke-1: a rename keeps the kind",
    ),
    "rename onto a held name": (
        lambda s: s.rename(SPOKE, HUB, {}),
        "Profile ut1-hub already has an ID line",
    ),
    "rename onto itself": (
        lambda s: s.rename(SPOKE, SPOKE, {}),
        "Profile ut1-spoke already has an ID line",
    ),
    "rename of an unknown name": (
        lambda s: s.rename(OTHER_PROFILE, NEW, {}),
        "Profile ut1-other has no ID line",
    ),
    "rename with an unknown referrer": (
        lambda s: s.rename(SPOKE, NEW, {EDGE: flat({})}),
        "Edge ut1-spoke-1: no ID line",
    ),
    "rename with a referrer under the old name": (
        lambda s: s.rename(SPOKE, NEW, {SPOKE: flat({})}),
        "Profile ut1-spoke: no ID line",
    ),
}


@pytest.mark.parametrize(("act", "reason"), REFUSED.values(), ids=REFUSED)
def test_a_refused_operation_changes_nothing(
    store: Store, act: Act, reason: str
) -> None:
    hold(store)
    before = store.state
    with pytest.raises(StateError, match=re.escape(reason)):
        act(store)
    assert store.state == before


def test_objects_of_two_kinds_may_have_one_number(store: Store) -> None:
    store.set_id(SPOKE, 7)
    store.set_id(EDGE, 7)
    assert store.state == unfinished(
        State(None, {SPOKE: 7, EDGE: 7}, frozenset(), {}, {})
    )


def test_the_longest_keys_are_held(store: Store) -> None:
    longest = ResourceKey("Profile", "a" * 999)
    leaves: dict[FieldPath, Json] = {
        ("a" * 1022,): {"a" * 1022: 1},
        ('"' * 254,): [{'"' * 511: "a" * 5000}],
    }
    building = Building(leaves, Sending(frozenset(leaves), leaves))
    store.set_id(longest, 1)
    store.record(longest, flat(leaves))
    store.write_building(longest, building)
    store.set_completed(ModuleKey(longest, "deviceSettings"), ON)
    assert store.state.previous == {longest: flat(leaves)}
    assert store.state.building == {longest: building}


class HeldLeaves(NamedTuple):
    write: Callable[[Store, Mapping[FieldPath, Json]], None]
    read: Callable[[State], Mapping[FieldPath, Json]]


def sent_leaves(state: State) -> Mapping[FieldPath, Json]:
    sending = state.building[SPOKE].sending
    assert sending is not None
    return sending.leaves


HELD_LEAVES: Final[Mapping[str, HeldLeaves]] = {
    "values": HeldLeaves(
        lambda s, leaves: s.record(SPOKE, flat(leaves)),
        lambda state: state.previous[SPOKE].leaves,
    ),
    "reading": HeldLeaves(
        lambda s, leaves: s.write_building(SPOKE, Building(leaves)),
        lambda state: state.building[SPOKE].reading,
    ),
    "sent values": HeldLeaves(
        lambda s, leaves: s.write_building(
            SPOKE, Building({}, Sending(frozenset(), leaves))
        ),
        sent_leaves,
    ),
}


@pytest.mark.parametrize("held", HELD_LEAVES.values(), ids=HELD_LEAVES)
def test_the_state_shares_nothing_with_its_caller(
    store: Store, held: HeldLeaves
) -> None:
    given: list[Json] = [1]
    leaves: dict[FieldPath, Json] = {("a",): given}
    store.set_id(SPOKE, 1)
    held.write(store, leaves)
    given.append(2)
    leaves["b",] = 3
    assert held.read(store.state) == {("a",): [1]}
    read = held.read(store.state)["a",]
    assert isinstance(read, list)
    read.append(2)
    assert held.read(store.state) == {("a",): [1]}


def test_a_store_shares_nothing_with_the_state_it_starts_from() -> None:
    given: list[Json] = [1]
    store = Store(
        owned(State(None, {SPOKE: 1}, frozenset(), {SPOKE: flat({("a",): given})}, {}))
    )
    given.append(2)
    assert store.state.previous == {SPOKE: flat({("a",): [1]})}


def test_values_read_as_they_would_from_a_file(store: Store) -> None:
    pair: Json = (1, 2)  # pyright: ignore[reportAssignmentType]  # a tuple is what this test passes
    store.set_id(SPOKE, 1)
    store.record(SPOKE, flat({("a",): pair, ("b",): {"c": pair}}))
    assert store.state.previous == {
        SPOKE: flat({("a",): [1, 2], ("b",): {"c": [1, 2]}})
    }


@final
class RecordingLayer:
    def __init__(self) -> None:
        self.saves: list[tuple[State, State]] = []

    def save(self, before: State, after: State) -> None:
        self.saves.append((before, after))


@final
class FailingLayer:
    def __init__(self, failure: BaseException) -> None:
        self.failure = failure
        self.calls = 0

    def save(self, before: State, after: State) -> None:
        del before, after
        self.calls += 1
        if self.calls == 2:
            raise self.failure


def test_a_save_comes_before_the_change() -> None:
    held: list[State] = []

    @final
    class Watching:
        def save(self, before: State, after: State) -> None:
            assert store.state.contents() == before.contents()
            held.append(after)

    store = assigned(Store(layer=Watching()))
    store.set_pending(GROUP)
    assert held == [store.state]
    assert store.state.pending == {GROUP}


def test_an_enterprise_is_saved_with_the_first_change_and_not_by_itself() -> None:
    layer = RecordingLayer()
    store = assigned(Store(layer=layer))
    assert same_state(store.state.contents(), EMPTY)
    assert layer.saves == []
    store.set_pending(GROUP)
    first = store.state
    assigned(store).set_id(GROUP, 7)
    assert layer.saves == [(EMPTY, first), (first, store.state)]
    assert first.enterprise == LOGICAL_ID


def test_nothing_is_held_before_an_enterprise_is_assigned() -> None:
    layer = RecordingLayer()
    store = Store(layer=layer)
    with pytest.raises(StateError, match="no enterprise is assigned"):
        store.set_pending(GROUP)
    assert store.state == EMPTY
    assert layer.saves == []


class Operation(NamedTuple):
    act: Act
    repeatable: bool = True


OPERATIONS: Final[Mapping[str, Operation]] = {
    "set_pending": Operation(lambda s: s.set_pending(EDGE)),
    "drop_pending": Operation(lambda s: s.drop_pending(GROUP)),
    "set_id": Operation(lambda s: s.set_id(GROUP, 5)),
    "write_building": Operation(lambda s: s.write_building(SPOKE, Building({}))),
    "record": Operation(lambda s: s.record(SPOKE, flat({("a",): [2]}))),
    "set_completed": Operation(
        lambda s: s.set_completed(ModuleKey(SPOKE, "firewall"), ON)
    ),
    "forget": Operation(lambda s: s.forget(SPOKE)),
    "set_applied": Operation(lambda s: s.set_applied("abc")),
    "rename": Operation(
        lambda s: s.rename(
            SPOKE, NEW, {HUB: flat({("b",): 1}), HELD_EDGE: flat({("b",): 2})}
        ),
        repeatable=False,
    ),
}


def filled() -> State:
    store = assigned(Store())
    fill(store)
    store.set_pending(GROUP)
    return store.state


@pytest.mark.parametrize("operation", OPERATIONS.values(), ids=OPERATIONS)
def test_each_operation_is_one_save(operation: Operation) -> None:
    layer = RecordingLayer()
    store = Store(filled(), layer)
    operation.act(store)
    assert layer.saves == [(filled(), store.state)]
    assert store.state != filled()


@pytest.mark.parametrize(
    "operation",
    [o for o in OPERATIONS.values() if o.repeatable],
    ids=[name for name, o in OPERATIONS.items() if o.repeatable],
)
def test_an_operation_that_changes_nothing_saves_nothing(operation: Operation) -> None:
    layer = RecordingLayer()
    store = Store(filled(), layer)
    operation.act(store)
    operation.act(store)
    assert len(layer.saves) == 1


FALSE: Final[Mapping[FieldPath, Json]] = {("a",): [False]}
ZERO: Final[Mapping[FieldPath, Json]] = {("a",): [0]}
FALSE_TO_ZERO: Final[Mapping[str, tuple[Act, Act]]] = {
    "values": (
        lambda s: s.record(SPOKE, flat(FALSE)),
        lambda s: s.record(SPOKE, flat(ZERO)),
    ),
    "reading": (
        lambda s: s.write_building(SPOKE, Building(FALSE)),
        lambda s: s.write_building(SPOKE, Building(ZERO)),
    ),
    "sent values": (
        lambda s: s.write_building(SPOKE, Building({}, Sending(frozenset(), FALSE))),
        lambda s: s.write_building(SPOKE, Building({}, Sending(frozenset(), ZERO))),
    ),
}


@pytest.mark.parametrize(("first", "second"), FALSE_TO_ZERO.values(), ids=FALSE_TO_ZERO)
def test_a_change_from_false_to_zero_is_saved(first: Act, second: Act) -> None:
    layer = RecordingLayer()
    store = Store(owned(State(None, {SPOKE: 1}, frozenset(), {}, {})), layer)
    first(store)
    before = store.state
    second(store)
    assert len(layer.saves) == 2
    assert not same_state(before, store.state)


@pytest.mark.parametrize("again", OPERATIONS.values(), ids=OPERATIONS)
def test_after_a_failed_save_every_write_is_refused(again: Operation) -> None:
    layer = FailingLayer(OSError("disk"))
    store = Store(filled(), layer)
    store.set_applied("first")
    before = store.state
    with pytest.raises(StateSaveError, match="disk"):
        store.set_applied("second")
    assert store.state == before
    with pytest.raises(StateSaveError, match="disk"):
        again.act(store)
    assert store.state == before
    assert layer.calls == 2


def test_after_an_interrupted_save_every_write_is_refused() -> None:
    layer = FailingLayer(KeyboardInterrupt())
    store = assigned(Store(layer=layer))
    store.set_pending(GROUP)
    before = store.state
    with pytest.raises(KeyboardInterrupt):
        store.set_id(GROUP, 7)
    with pytest.raises(StateSaveError, match="KeyboardInterrupt"):
        store.set_id(GROUP, 7)
    assert store.state == before
    assert layer.calls == 2


async def test_a_run_leaves_the_same_state_in_memory_as_in_a_folder(
    tmp_path: Path,
) -> None:
    store = Store()
    assert (await run_on(FakeVco(), DOCS, store)).ok
    assert (await run(FakeVco(), DOCS, tmp_path)).ok
    assert store.state == stored(tmp_path)


async def test_an_edit_leaves_the_same_state_in_memory_as_in_a_folder(
    tmp_path: Path,
) -> None:
    docs = with_profile(U1, with_guest_lease(U1.profiles[SPOKE.name], 12))
    left: list[State] = []
    for opened in STORES.values():
        fake = FakeVco(SPOKE_EDGES_STAGE)
        with opened(tmp_path) as store:
            await record_all(fake, U1, store)
            assert (await run_on(fake, docs, store)).ok
            left.append(store.state)
    memory, folder = left
    assert memory == folder
