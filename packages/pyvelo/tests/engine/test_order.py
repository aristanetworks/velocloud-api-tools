import time
from collections.abc import Callable

import pytest
from pyvelo.engine.order import (
    Job,
    Missing,
    Rounds,
    Start,
    StillNeeded,
    StillPointedAt,
    Stuck,
    components,
    order,
    reachable,
)

type Fact = tuple[str, ...]

NOTHING: Start[Fact, str] = Start(lambda _: False, {})
F: Fact = ("f",)
X: Fact = ("x",)
Y: Fact = ("y",)
Z: Fact = ("z",)


def _existing(
    *facts: Fact, pointers: dict[Fact, tuple[str, ...]] | None = None
) -> Start[Fact, str]:
    return Start(lambda fact: fact in facts, pointers or {})


def ring(size: int) -> list[Job[Fact, str]]:
    profiles = [f"P{i}" for i in range(size)]
    hubs = [f"E{(i + 1) % size}" for i in range(size)]
    seeds = [
        Job(f"{p}.deviceSettings", creates=frozenset({("seg", p, "Guest")}))
        for p in profiles
    ]
    roles = [
        Job(
            "hub_roles",
            needs_before=(("seg", p, "Guest"),),
            creates=frozenset({("role", e, p, "Guest")}),
        )
        for p, e in zip(profiles, hubs, strict=True)
    ]
    lists = [
        Job(
            f"{p}.deviceSettings",
            needs_before=(("role", e, p, "Guest"),),
            creates=frozenset({("listed", e, p, "Guest")}),
        )
        for p, e in zip(profiles, hubs, strict=True)
    ]
    return [*seeds, *roles, *lists]


def three_rounds(size: int) -> Rounds:
    return Rounds(
        (
            tuple(range(size)),
            tuple(range(size, 2 * size)),
            tuple(range(2 * size, 3 * size)),
        )
    )


HUB_CALLS: Start[Fact, str] = Start(lambda _: False, {}, frozenset({"hub_roles"}))


def test_two_edges_each_a_hub_for_the_others_profile_take_three_rounds() -> None:
    jobs: list[Job[Fact, str]] = [
        Job("P1.deviceSettings", creates=frozenset({("seg", "P1", "Guest")})),
        Job("P2.deviceSettings", creates=frozenset({("seg", "P2", "Guest")})),
        Job(
            "hub_roles",
            needs_before=(("seg", "P1", "Guest"),),
            creates=frozenset({("role", "E2", "P1", "Guest")}),
        ),
        Job(
            "hub_roles",
            needs_before=(("seg", "P2", "Guest"),),
            creates=frozenset({("role", "E1", "P2", "Guest")}),
        ),
        Job(
            "P1.deviceSettings",
            needs_before=(("role", "E2", "P1", "Guest"),),
            creates=frozenset({("listed", "E2", "P1", "Guest")}),
        ),
        Job(
            "P2.deviceSettings",
            needs_before=(("role", "E1", "P2", "Guest"),),
            creates=frozenset({("listed", "E1", "P2", "Guest")}),
        ),
    ]
    assert order(jobs, HUB_CALLS) == Rounds(((0, 1), (2, 3), (4, 5)))


@pytest.mark.parametrize("size", [2, 3, 5, 50])
def test_a_ring_of_any_length_takes_three_rounds(size: int) -> None:
    assert order(ring(size), HUB_CALLS) == three_rounds(size)


def test_a_need_nothing_creates_is_stuck_on_it() -> None:
    assert order([Job("A", needs_before=(X,))], NOTHING) == Stuck(
        (), {0: (Missing(X),)}
    )


def test_a_need_another_target_creates_waits_a_round() -> None:
    jobs: list[Job[Fact, str]] = [
        Job("A", needs_before=(X,)),
        Job("B", creates=frozenset({X})),
    ]
    assert order(jobs, NOTHING) == Rounds(((1,), (0,)))


def test_a_need_its_own_target_creates_shares_the_round() -> None:
    jobs: list[Job[Fact, str]] = [
        Job("A", needs_at_write=(X,)),
        Job("A", creates=frozenset({X})),
    ]
    assert order(jobs, NOTHING) == Rounds(((0, 1),))


def test_a_need_at_write_another_target_creates_waits_for_it() -> None:
    jobs: list[Job[Fact, str]] = [
        Job("A", needs_at_write=(X,)),
        Job("B", creates=frozenset({X})),
    ]
    assert order(jobs, NOTHING) == Rounds(((1,), (0,)))


def test_a_need_at_write_whose_giver_is_not_ready_drops_in_settling() -> None:
    jobs: list[Job[Fact, str]] = [
        Job("A", needs_at_write=(X,)),
        Job("A", needs_before=(Y,), creates=frozenset({X})),
    ]
    assert order(jobs, NOTHING) == Stuck((), {0: (Missing(X),), 1: (Missing(Y),)})
    waiting = [*jobs, Job("B", creates=frozenset({Y}))]
    assert order(waiting, NOTHING) == Rounds(((2,), (0, 1)))


def test_a_need_at_write_is_listed_after_the_needs_before() -> None:
    jobs: list[Job[Fact, str]] = [Job("A", needs_before=(Y,), needs_at_write=(X, Z))]
    assert order(jobs, _existing(Z)) == Stuck((), {0: (Missing(Y), Missing(X))})


def test_a_pointer_dropped_by_its_own_target_shares_the_round() -> None:
    jobs: list[Job[Fact, str]] = [
        Job("R", stops_pointing=frozenset({(F, "h")})),
        Job("R", deletes=(F,)),
    ]
    assert order(jobs, _existing(F, pointers={F: ("h",)})) == Rounds(((0, 1),))


def test_a_pointer_only_another_target_drops_waits_for_that_job() -> None:
    jobs: list[Job[Fact, str]] = [
        Job("A", stops_pointing=frozenset({(F, "h")})),
        Job("B", deletes=(F,)),
    ]
    assert order(jobs, _existing(F, pointers={F: ("h",)})) == Rounds(((0,), (1,)))


def test_a_pointer_nothing_drops_is_stuck() -> None:
    result = order([Job("B", deletes=(F,))], _existing(F, pointers={F: ("h",)}))
    assert isinstance(result, Stuck)
    assert result.waits == {0: (StillPointedAt(F, "h"),)}


def test_a_delete_waits_for_a_pending_job_that_needs_it() -> None:
    jobs: list[Job[Fact, str]] = [Job("A", deletes=(F,)), Job("B", needs_before=(F,))]
    assert order(jobs, _existing(F)) == Rounds(((1,), (0,)))


def test_a_pointer_a_sent_job_starts_blocks_a_later_delete() -> None:
    jobs: list[Job[Fact, str]] = [
        Job("Q", needs_before=(F,), starts_pointing=((F, "rule"),)),
        Job("R", deletes=(F,)),
    ]
    assert order(jobs, _existing(F)) == Stuck(
        ((0,),), {1: (StillPointedAt(F, "rule"),)}
    )


def test_a_module_target_not_wholly_ready_sends_only_what_is_waited_on() -> None:
    jobs: list[Job[Fact, str]] = [
        Job("A", creates=frozenset({X})),
        Job("A", creates=frozenset({Y})),
        Job("A", needs_before=(Z,)),
        Job("B", needs_before=(X,), creates=frozenset({Z})),
    ]
    assert order(jobs, NOTHING) == Rounds(((0,), (3,), (1, 2)))


def test_a_call_target_sends_every_ready_job() -> None:
    jobs: list[Job[Fact, str]] = [
        Job("call", creates=frozenset({X})),
        Job("call", needs_before=(Y,)),
        Job("B", creates=frozenset({Y})),
    ]
    start: Start[Fact, str] = Start(lambda _: False, {}, frozenset({"call"}))
    assert order(jobs, start) == Rounds(((0, 2), (1,)))
    assert order(jobs, NOTHING) == Rounds(((2,), (0, 1)))


def test_a_job_after_a_pending_anchor_that_is_not_ready_is_not_sent() -> None:
    jobs: list[Job[Fact, str]] = [
        Job("A", needs_before=(Z,)),
        Job("A", creates=frozenset({X}), after=frozenset({0})),
        Job("B", needs_before=(X,), creates=frozenset({Z})),
    ]
    assert order(jobs, NOTHING) == Stuck((), {0: (Missing(Z),), 2: (Missing(X),)})


def test_a_job_after_a_ready_anchor_shares_its_round() -> None:
    jobs: list[Job[Fact, str]] = [
        Job("A", creates=frozenset({Y})),
        Job("A", creates=frozenset({X}), after=frozenset({0})),
        Job("B", needs_before=(X,), creates=frozenset({Z})),
        Job("A", needs_before=(Z,)),
    ]
    assert order(jobs, NOTHING) == Rounds(((0, 1), (2,), (3,)))


def test_settling_drops_a_job_whose_only_dropper_drops() -> None:
    facts: list[Fact] = [("f", "0"), ("f", "1"), ("f", "2")]
    jobs: list[Job[Fact, str]] = [
        Job("QOS", deletes=(facts[0],)),
        Job("QOS", deletes=(facts[1],), stops_pointing=frozenset({(facts[0], "h0")})),
        Job("QOS", deletes=(facts[2],), stops_pointing=frozenset({(facts[1], "h1")})),
    ]
    pointers = {fact: (f"h{i}",) for i, fact in enumerate(facts)}
    assert order(jobs, _existing(*facts, pointers=pointers)) == Stuck(
        (),
        {i: (StillPointedAt(fact, f"h{i}"),) for i, fact in enumerate(facts)},
    )


def test_waits_list_needs_then_each_deleted_fact_with_its_pointers_and_needers() -> (
    None
):
    n1, n2, t1, t2, m = ("n1",), ("n2",), ("t1",), ("t2",), ("m",)
    jobs: list[Job[Fact, str]] = [
        Job(
            "A",
            needs_before=(n1, n2),
            deletes=(t1, t2),
            stops_pointing=frozenset({(t1, "h2")}),
        ),
        Job("B", needs_before=(t1, m)),
        Job("C", needs_before=(t2, t1, m)),
    ]
    start = _existing(t1, t2, pointers={t1: ("h1", "h2", "h4"), t2: ("h3",)})
    assert order(jobs, start) == Stuck(
        (),
        {
            0: (
                Missing(n1),
                Missing(n2),
                StillPointedAt(t1, "h1"),
                StillPointedAt(t1, "h4"),
                StillNeeded(t1, 1),
                StillNeeded(t1, 2),
                StillPointedAt(t2, "h3"),
                StillNeeded(t2, 2),
            ),
            1: (Missing(m),),
            2: (Missing(m),),
        },
    )


def test_the_pointers_a_job_starts_are_listed_in_the_order_given() -> None:
    started = ((F, "p3"), (F, "p1"), (F, "p2"))
    jobs: list[Job[Fact, str]] = [
        Job("Q", creates=frozenset({X}), starts_pointing=started),
        Job("R", needs_before=(X,), deletes=(F,)),
    ]
    assert order(jobs, _existing(F)) == Stuck(
        ((0,),), {1: tuple(StillPointedAt(f, p) for f, p in started)}
    )


@pytest.mark.parametrize(
    ("field", "make"),
    [
        ("needs_before", lambda: Job("A", needs_before=(X, Y, X))),
        ("deletes", lambda: Job("A", deletes=(X, X))),
        ("starts_pointing", lambda: Job("A", starts_pointing=((X, "h"), (X, "h")))),
    ],
)
def test_a_job_that_repeats_a_value_is_refused(
    field: str, make: Callable[[], Job[Fact, str]]
) -> None:
    with pytest.raises(ValueError, match=field):
        _ = make()


def test_a_job_that_repeats_a_need_at_write_is_refused() -> None:
    with pytest.raises(ValueError, match="needs_at_write"):
        _ = Job("A", needs_at_write=(X, X))


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a needer is never counted as waited on: in a module target not wholly "
        "ready, it waits for its target's last round, and the delete it blocks "
        "waits on it, so neither is sent"
    ),
)
def test_a_needer_in_a_module_target_not_wholly_ready_goes_before_the_delete() -> None:
    jobs: list[Job[int, str]] = [Job("a", needs_before=(5,)), Job("a", deletes=(5,))]
    start: Start[int, str] = Start(lambda fact: fact == 5, {})
    assert order(jobs, start) == Rounds(((0,), (1,)))


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "nothing orders a job that starts a pointer against one that drops it: "
        "sent in one round, the drop applies first and the pointer stays, so a "
        "later delete of its fact is stuck"
    ),
)
def test_a_pointer_started_and_dropped_in_one_round_does_not_block_a_delete() -> None:
    jobs: list[Job[Fact, str]] = [
        Job("a", starts_pointing=((F, "h"),)),
        Job("b", stops_pointing=frozenset({(F, "h")})),
        Job("c", needs_before=(Y,), deletes=(F,)),
        Job("a", creates=frozenset({Y})),
    ]
    assert isinstance(order(jobs, _existing(F)), Rounds)


def test_a_long_chain_of_dropped_pointers_settles_in_linear_time() -> None:
    size = 1000
    jobs: list[Job[int, tuple[str, int]]] = [
        Job(
            "QOS",
            deletes=(i,),
            stops_pointing=frozenset({(i - 1, ("h", i - 1))}) if i else frozenset(),
        )
        for i in range(size)
    ]
    start: Start[int, tuple[str, int]] = Start(
        lambda _: True, {i: (("h", i),) for i in range(size)}
    )
    began = time.perf_counter()
    result = order(jobs, start)
    took = time.perf_counter() - began
    assert result == Stuck((), {i: (StillPointedAt(i, ("h", i)),) for i in range(size)})
    assert took < 0.1


def test_a_ring_of_a_thousand_profiles_orders_in_a_second() -> None:
    jobs = ring(1000)
    began = time.perf_counter()
    result = order(jobs, HUB_CALLS)
    took = time.perf_counter() - began
    assert result == three_rounds(1000)
    assert took < 1


def test_components_of_a_cycle_and_a_tail() -> None:
    edges = {0: [1], 1: [2], 2: [0, 3], 3: []}
    assert components([0, 1, 2, 3], edges.__getitem__) == {0: 0, 1: 0, 2: 0, 3: 3}
    assert components([3, 2, 1, 0], edges.__getitem__) == {3: 0, 2: 1, 0: 1, 1: 1}


def test_reachable_follows_edges_until_closed() -> None:
    edges = {0: [1], 1: [2], 2: [0, 3], 3: []}
    assert reachable({1}, edges.__getitem__) == {0, 1, 2, 3}
    assert reachable({3}, edges.__getitem__) == {3}
