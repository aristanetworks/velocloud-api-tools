from collections.abc import Sequence
from dataclasses import dataclass, replace

from hypothesis import given
from hypothesis import strategies as st
from pyvelo.engine.order import Job, Rounds, Start, StillNeeded, Stuck, Wait, order

from .strategies import PROPERTY_SETTINGS

TARGETS = ("a", "b", "c")
FACTS = range(6)
POINTERS = range(3)

type Pointing = tuple[int, int]


@dataclass(frozen=True, slots=True)
class Case:
    jobs: tuple[Job[int, int], ...]
    start: Start[int, int]
    exists: frozenset[int]


@dataclass(frozen=True, slots=True)
class State:
    exists: frozenset[int]
    pointing: frozenset[Pointing]


def _facts(draw: st.DrawFn) -> tuple[int, ...]:
    return tuple(draw(st.lists(st.sampled_from(FACTS), unique=True, max_size=3)))


def _pointings(draw: st.DrawFn) -> frozenset[Pointing]:
    return frozenset(
        draw(
            st.sets(
                st.tuples(st.sampled_from(FACTS), st.sampled_from(POINTERS)),
                max_size=2,
            )
        )
    )


@st.composite
def orders(draw: st.DrawFn) -> Case:
    call_targets = frozenset(draw(st.sets(st.sampled_from(TARGETS))))
    size = draw(st.integers(1, 8))
    targets = [draw(st.sampled_from(TARGETS)) for _ in range(size)]
    jobs: list[Job[int, int]] = []
    for index, target in enumerate(targets):
        kin = [i for i, other in enumerate(targets) if other == target and i != index]
        jobs.append(
            Job(
                target,
                needs_before=_facts(draw),
                creates=frozenset(_facts(draw)),
                deletes=_facts(draw),
                stops_pointing=_pointings(draw),
                starts_pointing=_pointings(draw),
                after=frozenset(draw(st.sets(st.sampled_from(kin))))
                if kin
                else frozenset(),
            )
        )
    exists = frozenset(draw(st.sets(st.sampled_from(FACTS))))
    pointers: dict[int, tuple[int, ...]] = {}
    for fact in FACTS:
        at = draw(st.lists(st.sampled_from(POINTERS), unique=True, max_size=2))
        if at:
            pointers[fact] = tuple(at)
    return Case(tuple(jobs), Start(exists.__contains__, pointers, call_targets), exists)


def _rounds(result: Rounds | Stuck[int, int]) -> tuple[tuple[int, ...], ...]:
    return result.rounds


def _start_state(case: Case) -> State:
    return State(
        case.exists,
        frozenset(
            (f, h) for f, pointers in case.start.pointers.items() for h in pointers
        ),
    )


def _after(state: State, sent: Sequence[Job[int, int]]) -> State:
    deleted = {f for w in sent for f in w.deletes}
    created = {f for w in sent for f in w.creates}
    dropped = {pointing for w in sent for pointing in w.stops_pointing}
    started = {pointing for w in sent for pointing in w.starts_pointing}
    return State(
        frozenset((state.exists - deleted) | created),
        frozenset((state.pointing - dropped) | started),
    )


def replay(case: Case, rounds: Sequence[Sequence[int]]) -> list[State]:
    states = [_start_state(case)]
    for sent in rounds:
        states.append(_after(states[-1], [case.jobs[i] for i in sent]))
    return states


def _renumbered(wait: Wait[int, int], moved: Sequence[int]) -> Wait[int, int]:
    return (
        StillNeeded(wait.fact, moved[wait.job])
        if isinstance(wait, StillNeeded)
        else wait
    )


def _round_of(rounds: Sequence[Sequence[int]]) -> dict[int, int]:
    return {i: r for r, sent in enumerate(rounds) for i in sent}


@given(orders(), st.data())
@PROPERTY_SETTINGS
def test_the_same_jobs_in_any_order_give_the_same_rounds(
    case: Case, data: st.DataObject
) -> None:
    size = len(case.jobs)
    moved = data.draw(st.permutations(range(size)))
    place = {old: new for new, old in enumerate(moved)}
    jobs = tuple(
        replace(
            case.jobs[old],
            after=frozenset(place[a] for a in case.jobs[old].after),
        )
        for old in moved
    )
    first = order(case.jobs, case.start)
    second = order(jobs, case.start)
    assert type(first) is type(second)
    assert [set(r) for r in first.rounds] == [
        {moved[i] for i in r} for r in second.rounds
    ]
    if isinstance(first, Stuck) and isinstance(second, Stuck):
        assert {i: set(w) for i, w in first.waits.items()} == {
            moved[i]: {_renumbered(w, moved) for w in waits}
            for i, waits in second.waits.items()
        }


@given(orders())
@PROPERTY_SETTINGS
def test_each_jobs_needs_exist_before_its_round(case: Case) -> None:
    rounds = _rounds(order(case.jobs, case.start))
    states = replay(case, rounds)
    for r, sent in enumerate(rounds):
        for i in sent:
            assert set(case.jobs[i].needs_before) <= states[r].exists


@given(orders())
@PROPERTY_SETTINGS
def test_no_job_is_sent_while_a_pointer_at_what_it_deletes_remains(case: Case) -> None:
    rounds = _rounds(order(case.jobs, case.start))
    states = replay(case, rounds)
    for r, sent in enumerate(rounds):
        for i in sent:
            job = case.jobs[i]
            dropped = {
                pointing
                for j in sent
                if case.jobs[j].target == job.target
                for pointing in case.jobs[j].stops_pointing
            }
            for fact, pointer in states[r].pointing:
                if fact in job.deletes:
                    assert (fact, pointer) in dropped


@given(orders())
@PROPERTY_SETTINGS
def test_no_job_is_sent_before_a_pending_job_that_needs_what_it_deletes(
    case: Case,
) -> None:
    rounds = _rounds(order(case.jobs, case.start))
    at = _round_of(rounds)
    for deleter, sent_at in at.items():
        for needer, job in enumerate(case.jobs):
            if needer != deleter and set(job.needs_before) & set(
                case.jobs[deleter].deletes
            ):
                assert needer in at
                assert at[needer] < sent_at


def _waited_in(
    case: Case, rounds: Sequence[Sequence[int]], r: int, target: str
) -> set[int]:
    sent_by = {i for sent in rounds[: r + 1] for i in sent}
    later = [w for i, w in enumerate(case.jobs) if i not in sent_by]
    here = [i for i in rounds[r] if case.jobs[i].target == target]
    waited = {
        i
        for i in here
        if any(
            case.jobs[i].creates & set(w.needs_before)
            or any(f in w.deletes for f, _ in case.jobs[i].stops_pointing)
            for w in later
        )
    }
    grew = True
    while grew:
        grew = False
        for i in here:
            if i in waited:
                continue
            job = case.jobs[i]
            if any(
                i in case.jobs[j].after
                or any(f in case.jobs[j].deletes for f, _ in job.stops_pointing)
                for j in waited
            ):
                waited.add(i)
                grew = True
    return waited


@given(orders())
@PROPERTY_SETTINGS
def test_a_module_job_nothing_waits_on_goes_in_its_targets_last_round(
    case: Case,
) -> None:
    rounds = _rounds(order(case.jobs, case.start))
    last: dict[str, int] = {}
    for r, sent in enumerate(rounds):
        for i in sent:
            last[case.jobs[i].target] = r
    for r, sent in enumerate(rounds):
        for target in {case.jobs[i].target for i in sent} - case.start.call_targets:
            if r == last[target]:
                continue
            waited = _waited_in(case, rounds, r, target)
            assert {i for i in sent if case.jobs[i].target == target} <= waited


def _blocked_on_its_own(
    case: Case, state: State, pending: set[int], index: int
) -> bool:
    job = case.jobs[index]
    if any(f not in state.exists for f in job.needs_before):
        return True
    for fact, pointer in state.pointing:
        if fact not in job.deletes or (fact, pointer) in job.stops_pointing:
            continue
        if not any(
            case.jobs[j].target == job.target
            and (fact, pointer) in case.jobs[j].stops_pointing
            for j in pending
        ):
            return True
    return any(
        j != index and set(case.jobs[j].needs_before) & set(job.deletes)
        for j in pending
    )


@given(orders())
@PROPERTY_SETTINGS
def test_a_stuck_result_names_exactly_the_jobs_that_are_not_ready(case: Case) -> None:
    result = order(case.jobs, case.start)
    sent = set(_round_of(result.rounds))
    if isinstance(result, Rounds):
        assert sent == set(range(len(case.jobs)))
        return
    pending = set(range(len(case.jobs))) - sent
    assert set(result.waits) <= pending
    assert all(result.waits.values())
    state = replay(case, result.rounds)[-1]
    for index in pending:
        if _blocked_on_its_own(case, state, pending, index):
            assert index in result.waits


def _edges(case: Case) -> tuple[set[tuple[int, int]], set[tuple[int, int]]]:
    jobs = case.jobs
    strict: set[tuple[int, int]] = set()
    loose: set[tuple[int, int]] = set()
    for t, deleter in enumerate(jobs):
        loose.update((a, t) for a in deleter.after)
        for i, other in enumerate(jobs):
            if other.creates & set(deleter.needs_before):
                strict.add((i, t))
            if i == t:
                continue
            if set(other.needs_before) & set(deleter.deletes):
                strict.add((i, t))
            if any(f in deleter.deletes for f, _ in other.stops_pointing):
                (loose if other.target == deleter.target else strict).add((i, t))
    return strict, loose


def _no_cycle_through_a_strict_edge(case: Case) -> bool:
    strict, loose = _edges(case)
    size = len(case.jobs)
    reach = [
        [(i, j) in strict or (i, j) in loose for j in range(size)] for i in range(size)
    ]
    for k in range(size):
        for i in range(size):
            if reach[i][k]:
                for j in range(size):
                    reach[i][j] = reach[i][j] or reach[k][j]
    return not any(reach[j][i] for i, j in strict)


def _premise(case: Case) -> bool:
    jobs = case.jobs
    created = {f for w in jobs for f in w.creates}
    if any(
        f not in case.exists and f not in created for w in jobs for f in w.needs_before
    ):
        return False
    deleted = {f for w in jobs for f in w.deletes}
    if any(f in deleted for w in jobs for f, _ in w.starts_pointing):
        return False
    if any(
        set(needer.needs_before) & set(deleter.deletes)
        and needer.target not in case.start.call_targets
        for n, needer in enumerate(jobs)
        for t, deleter in enumerate(jobs)
        if n != t
    ):
        return False
    dropped = {pointing for w in jobs for pointing in w.stops_pointing}
    start = _start_state(case).pointing
    if any(pointing[0] in deleted and pointing not in dropped for pointing in start):
        return False
    return _no_cycle_through_a_strict_edge(case)


@given(orders())
@PROPERTY_SETTINGS
def test_every_job_is_sent_when_nothing_must_come_before_itself(case: Case) -> None:
    if not _premise(case):
        return
    result = order(case.jobs, case.start)
    assert isinstance(result, Rounds)
    assert set(_round_of(result.rounds)) == set(range(len(case.jobs)))
