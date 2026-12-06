from collections.abc import Sequence
from dataclasses import dataclass, replace

from hypothesis import assume, event, given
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
                needs_at_write=_facts(draw),
                creates=frozenset(_facts(draw)),
                deletes=_facts(draw),
                stops_pointing=_pointings(draw),
                starts_pointing=tuple(_pointings(draw)),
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
            job = case.jobs[i]
            assert set(job.needs_before) <= states[r].exists
            for fact in job.needs_at_write:
                assert fact in states[r].exists or any(
                    case.jobs[j].target == job.target and fact in case.jobs[j].creates
                    for j in sent
                )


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


def _pointer_predecessors(case: Case, index: int) -> set[int]:
    job = case.jobs[index]
    initially_pointing = _start_state(case).pointing
    deleted = {fact for other in case.jobs for fact in other.deletes}
    dropping = job.stops_pointing.difference(job.starts_pointing)
    return {
        start
        for start, other in enumerate(case.jobs)
        if start != index
        for pointing in other.starts_pointing
        if pointing not in initially_pointing
        and pointing[0] in deleted
        and (pointing in dropping or pointing[0] in job.deletes)
        and any(
            pointing in drop.stops_pointing and pointing not in drop.starts_pointing
            for drop in case.jobs
        )
    }


def _waited_in(
    case: Case, rounds: Sequence[Sequence[int]], r: int, target: str
) -> set[int]:
    sent_by = {i for sent in rounds[: r + 1] for i in sent}
    later = [w for i, w in enumerate(case.jobs) if i not in sent_by]
    pointer_waits = {
        start
        for j in range(len(case.jobs))
        if j not in sent_by
        for start in _pointer_predecessors(case, j)
    }
    here = [i for i in rounds[r] if case.jobs[i].target == target]
    waited = {
        i
        for i in here
        if i in pointer_waits
        or any(
            case.jobs[i].creates & {*w.needs_before, *w.needs_at_write}
            or any(f in w.deletes for f, _ in case.jobs[i].stops_pointing)
            or set(case.jobs[i].needs_before) & set(w.deletes)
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
                or job.creates & set(case.jobs[j].needs_at_write)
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


def _unmet_at_write(case: Case, state: State, index: int) -> list[int]:
    job = case.jobs[index]
    return [
        f
        for f in job.needs_at_write
        if f not in job.needs_before and f not in state.exists
    ]


def _given_by(case: Case, index: int, fact: int, among: set[int]) -> bool:
    return any(
        case.jobs[j].target == case.jobs[index].target and fact in case.jobs[j].creates
        for j in among
    )


def _blocked_on_its_own(
    case: Case, state: State, pending: set[int], index: int
) -> bool:
    job = case.jobs[index]
    if _pointer_predecessors(case, index) & pending:
        return True
    if any(f not in state.exists for f in job.needs_before):
        return True
    if any(
        not _given_by(case, index, f, pending)
        for f in _unmet_at_write(case, state, index)
    ):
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


def _settled(case: Case, state: State, pending: set[int]) -> set[int]:
    ready = {i for i in pending if not _blocked_on_its_own(case, state, pending, i)}
    while True:
        dropped = {
            i
            for i in ready
            if any(
                fact in case.jobs[i].deletes
                and (fact, pointer) not in case.jobs[i].stops_pointing
                and not any(
                    case.jobs[j].target == case.jobs[i].target
                    and (fact, pointer) in case.jobs[j].stops_pointing
                    for j in ready
                )
                for fact, pointer in state.pointing
            )
            or any(
                not _given_by(case, i, f, ready)
                for f in _unmet_at_write(case, state, i)
            )
        }
        if not dropped:
            return ready
        ready -= dropped


@given(orders())
@PROPERTY_SETTINGS
def test_a_stuck_result_names_exactly_the_jobs_that_are_not_ready(case: Case) -> None:
    result = order(case.jobs, case.start)
    sent = set(_round_of(result.rounds))
    if isinstance(result, Rounds):
        assert sent == set(range(len(case.jobs)))
        return
    pending = set(range(len(case.jobs))) - sent
    assert all(result.waits.values())
    state = replay(case, result.rounds)[-1]
    assert set(result.waits) == pending - _settled(case, state, pending)


def _edges(case: Case) -> tuple[set[tuple[int, int]], set[tuple[int, int]]]:
    jobs = case.jobs
    strict: set[tuple[int, int]] = set()
    loose: set[tuple[int, int]] = set()
    for t, later in enumerate(jobs):
        loose.update((a, t) for a in later.after)
        for i, other in enumerate(jobs):
            if other.creates & set(later.needs_before):
                strict.add((i, t))
            if i == t:
                continue
            if other.creates & set(later.needs_at_write):
                (loose if other.target == later.target else strict).add((i, t))
            if set(other.needs_before) & set(later.deletes):
                strict.add((i, t))
            if any(f in later.deletes for f, _ in other.stops_pointing):
                (loose if other.target == later.target else strict).add((i, t))
    return strict, loose


def _closure(size: int, edges: set[tuple[int, int]]) -> list[list[bool]]:
    reach = [[(i, j) in edges for j in range(size)] for i in range(size)]
    for k in range(size):
        for i in range(size):
            if reach[i][k]:
                for j in range(size):
                    reach[i][j] = reach[i][j] or reach[k][j]
    return reach


def _reach(case: Case) -> tuple[set[tuple[int, int]], list[list[bool]]]:
    strict, loose = _edges(case)
    return strict, _closure(len(case.jobs), strict | loose)


def _sole_droppers(case: Case, deleter: int) -> list[int]:
    found: list[int] = []
    for fact, pointer in _start_state(case).pointing:
        if fact not in case.jobs[deleter].deletes:
            continue
        droppers = [
            i
            for i, job in enumerate(case.jobs)
            if (fact, pointer) in job.stops_pointing
        ]
        if len(droppers) == 1 and droppers[0] != deleter:
            found.append(droppers[0])
    return found


def _enforced(case: Case) -> tuple[set[tuple[int, int]], list[list[bool]]]:
    jobs = case.jobs
    strict: set[tuple[int, int]] = set()
    loose: set[tuple[int, int]] = set()
    for t, later in enumerate(jobs):
        if later.target not in case.start.call_targets:
            loose.update((a, t) for a in later.after)
        for fact in later.needs_before:
            makers = [i for i, job in enumerate(jobs) if fact in job.creates]
            if fact not in case.exists and len(makers) == 1 and makers[0] != t:
                strict.add((makers[0], t))
        for fact in later.needs_at_write:
            makers = [i for i, job in enumerate(jobs) if fact in job.creates]
            if fact not in case.exists and len(makers) == 1 and makers[0] != t:
                same = jobs[makers[0]].target == later.target
                (loose if same else strict).add((makers[0], t))
        for i, other in enumerate(jobs):
            if i != t and set(other.needs_before) & set(later.deletes):
                strict.add((i, t))
        for d in _sole_droppers(case, t):
            (loose if jobs[d].target == later.target else strict).add((d, t))
    return strict, _closure(len(jobs), strict | loose)


def _strictly_before(
    enforced: tuple[set[tuple[int, int]], list[list[bool]]], first: int, then: int
) -> bool:
    strict, reach = enforced
    return any(
        (first == a or reach[first][a]) and (b == then or reach[b][then])
        for a, b in strict
    )


def _free_at_start(case: Case, target: str) -> bool:
    own = [job for job in case.jobs if job.target == target]
    given = case.exists | {f for job in own for f in job.creates}
    return all(
        set(job.needs_before) <= case.exists
        and set(job.needs_at_write) <= given
        and not job.deletes
        for job in own
    )


def _premise(case: Case) -> bool:
    jobs = case.jobs
    strict, reach = _reach(case)
    if any(reach[j][i] for i, j in strict):
        return False
    created = {f for job in jobs for f in job.creates}
    if any(
        f not in case.exists and f not in created
        for job in jobs
        for f in (*job.needs_before, *job.needs_at_write)
    ):
        return False
    dropped = {pointing for job in jobs for pointing in job.stops_pointing}
    deleted = {f for job in jobs for f in job.deletes}
    if any(f in deleted for job in jobs for f in job.needs_at_write):
        return False
    if any(
        f in deleted and (f, p) not in dropped for f, p in _start_state(case).pointing
    ):
        return False
    enforced = _enforced(case)
    for n, job in enumerate(jobs):
        for fact, pointer in job.starts_pointing:
            if fact not in deleted:
                continue
            if (fact, pointer) in dropped or any(
                d != n
                and fact in other.deletes
                and not _strictly_before(enforced, d, n)
                for d, other in enumerate(jobs)
            ):
                return False
    return not any(
        set(needer.needs_before) & set(job.deletes)
        and needer.target not in case.start.call_targets
        and not _free_at_start(case, needer.target)
        for n, needer in enumerate(jobs)
        for t, job in enumerate(jobs)
        if n != t
    )


def _deletable(
    k: int, needs: list[tuple[int, ...]], at_write: list[tuple[int, ...]]
) -> list[int]:
    return [
        f
        for f in FACTS
        if all(j < k for j, need in enumerate(needs) if j != k and f in need)
        and not any(f in need for need in at_write)
    ]


@st.composite
def sendable(draw: st.DrawFn) -> Case:
    calls = frozenset(draw(st.sets(st.sampled_from(TARGETS))))
    size = draw(st.integers(2, 8))
    targets = [draw(st.sampled_from(TARGETS)) for _ in range(size)]
    exists = frozenset(draw(st.sets(st.sampled_from(FACTS))))
    made = set(exists)
    needs: list[tuple[int, ...]] = []
    at_write: list[tuple[int, ...]] = []
    creates: list[frozenset[int]] = []
    for _ in range(size):
        pool = sorted(made)
        for drawn in (needs, at_write):
            drawn.append(
                tuple(draw(st.lists(st.sampled_from(pool), unique=True, max_size=2)))
                if pool
                else ()
            )
        needed = {f for need in (*needs, *at_write) for f in need}
        free = [f for f in FACTS if f not in needed]
        creates.append(
            frozenset(draw(st.sets(st.sampled_from(free), max_size=2)))
            if free
            else frozenset()
        )
        made |= creates[-1]
    deletes: list[tuple[int, ...]] = []
    for k in range(size):
        pool = _deletable(k, needs, at_write)
        deletes.append(
            tuple(draw(st.lists(st.sampled_from(pool), unique=True, max_size=2)))
            if pool
            else ()
        )
    pointers: dict[int, tuple[int, ...]] = {}
    for fact in FACTS:
        at = draw(st.lists(st.sampled_from(POINTERS), unique=True, max_size=2))
        if at:
            pointers[fact] = tuple(at)
    stops: list[set[Pointing]] = [set() for _ in range(size)]
    for k, deleted in enumerate(deletes):
        for fact in deleted:
            for pointer in pointers.get(fact, ()):
                stops[draw(st.integers(0, k))].add((fact, pointer))
    held = {(f, p) for f, ps in pointers.items() for p in ps}
    jobs: list[Job[int, int]] = []
    for k in range(size):
        fresh = [
            (f, p)
            for f in FACTS
            for p in POINTERS
            if (f, p) not in held and not any(f in deletes[j] for j in range(k, size))
        ]
        kin = [j for j in range(k) if targets[j] == targets[k]]
        jobs.append(
            Job(
                targets[k],
                needs_before=needs[k],
                needs_at_write=at_write[k],
                creates=creates[k],
                deletes=deletes[k],
                stops_pointing=frozenset(stops[k]),
                starts_pointing=tuple(
                    draw(st.lists(st.sampled_from(fresh), unique=True, max_size=2))
                )
                if fresh
                else (),
                after=frozenset(draw(st.sets(st.sampled_from(kin))))
                if kin
                else frozenset(),
            )
        )
    moved = draw(st.permutations(range(size)))
    place = {old: new for new, old in enumerate(moved)}
    shuffled = tuple(
        replace(jobs[old], after=frozenset(place[a] for a in jobs[old].after))
        for old in moved
    )
    return Case(shuffled, Start(exists.__contains__, pointers, calls), exists)


@given(sendable())
@PROPERTY_SETTINGS
def test_every_job_is_sent_when_nothing_must_come_before_itself(case: Case) -> None:
    assume(_premise(case))
    event(f"{len(case.jobs)} jobs")
    result = order(case.jobs, case.start)
    assert isinstance(result, Rounds)
    assert set(_round_of(result.rounds)) == set(range(len(case.jobs)))
