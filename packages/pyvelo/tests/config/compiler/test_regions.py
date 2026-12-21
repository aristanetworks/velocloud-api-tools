from dataclasses import replace

from compiler_planning import OWNER, Step, expects, put, rollout, setting
from pyvelo.config.compiler.actions import (
    Bind,
    Candidate,
    Invalidate,
    Limits,
    Operation,
    Problem,
    Witness,
    World,
)
from pyvelo.config.compiler.keys import Key
from pyvelo.config.compiler.regions import Coupled, forced, partition
from pyvelo.config.compiler.simulate import advance, unmet
from pyvelo.config.compiler.solve import solve
from pyvelo.config.compiler.values import Known


def test_each_child_is_forced_between_two_fixed_publications() -> None:
    problem = rollout(1000)
    regions = partition(problem)
    assert len(regions) == 1002
    state = problem.initial
    publications = searched = 0
    for region in regions:
        plan = forced(region, state)
        assert isinstance(plan, Witness)
        searched += plan.searched_regions
        publications += plan.publications
        (occurrence,) = plan.occurrences
        proposed = advance(state, occurrence.candidate)
        assert isinstance(proposed, World)
        state = proposed
    assert not unmet(problem.goals, state)
    assert searched == 0
    assert publications == 1002
    assert regions == partition(
        replace(problem, candidates=tuple(reversed(problem.candidates)))
    )


def test_join_needs_exact_assignment_set_even_after_each_child_is_verified() -> None:
    problem = rollout(2)
    region = partition(problem)[-1]
    state = World(
        {
            setting("address", c.operation.entity): Known(1)
            for c in problem.candidates
            if c.operation.entity != OWNER
        }
    )
    assert isinstance(forced(region, state), Coupled)


def test_mutual_retirement_and_self_guard_are_coupled_at_entry() -> None:
    left, right = setting("source"), setting("destination")
    initial = World({left: Known(1), right: Known(1)})
    actions = tuple(
        Candidate(
            Operation(Step.RETIRE if i == 0 else Step.DETACH, OWNER),
            (expects(a, 0),),
            (put(b, 0),),
        )
        for i, (a, b) in enumerate(((left, right), (right, left)))
    )
    single_cycle = Problem(
        initial, (expects(left, 0), expects(right, 0)), frozenset(), actions
    )
    (coupled,) = partition(single_cycle)
    result = forced(coupled, initial)
    assert isinstance(result, Coupled)
    assert result.entrance == initial
    loop = replace(actions[0], requires=(expects(right, 0),))
    (reflexive,) = partition(replace(single_cycle, candidates=(loop,)))
    assert reflexive.coupled


def test_detach_precedes_the_loss_of_its_target() -> None:
    target, source = setting("vlans"), setting("destination")
    other = replace(OWNER, key=Key("Profile", "another"))
    detach = Candidate(
        Operation(Step.DETACH, OWNER), (expects(target, 1),), (put(source, 0),)
    )
    retire = Candidate(Operation(Step.RETIRE, other), (), (put(target, 0),))
    problem = Problem(
        World({target: Known(1)}),
        (expects(source, 0), expects(target, 0)),
        frozenset(),
        (retire, detach),
    )
    assert [r.candidates for r in partition(problem)] == [(detach,), (retire,)]


def test_optional_prerequisite_stays_inside_the_choice() -> None:
    left, right = setting("source"), setting("destination")
    first = Candidate(Operation(Step.PREPARE, OWNER), (), (put(left, 1),))
    second = Candidate(
        Operation(Step.PUBLISH, replace(OWNER, generation=2)),
        (expects(left, 1),),
        (put(right, 1),),
    )
    direct = Candidate(
        Operation(Step.PUBLISH, replace(OWNER, generation=3)), (), (put(right, 1),)
    )
    problem = Problem(
        World({}), (expects(right, 1),), frozenset(), (first, second, direct)
    )
    (choice,) = partition(problem)
    assert choice.coupled
    assert set(choice.candidates) == {first, second, direct}


def test_verified_binding_is_consumed_before_invalidation() -> None:
    output = Bind(OWNER, "logical_id")
    target = setting("destination", replace(OWNER, generation=2))
    consume = Candidate(
        Operation(Step.PUBLISH, replace(OWNER, generation=2)),
        (output,),
        (put(target, 1),),
    )
    retire = Candidate(
        Operation(Step.RETIRE, OWNER),
        (),
        (Invalidate(OWNER), put(setting("enabled"), 0)),
    )
    problem = Problem(
        World({}, frozenset({output})),
        (expects(target, 1), expects(setting("enabled"), 0)),
        frozenset(),
        (retire, consume),
    )
    assert [r.candidates for r in partition(problem)] == [(consume,), (retire,)]


def test_solver_counts_the_whole_rollout_without_spending_search_budget() -> None:
    plan = solve(rollout(1000), Limits(expansions=0, region_size=0))
    assert isinstance(plan, Witness)
    assert plan.searched_regions == 0
    assert plan.counts.expansions == 0
    assert plan.counts.candidates == plan.counts.regions == 1002
    assert plan.publications == 1002
