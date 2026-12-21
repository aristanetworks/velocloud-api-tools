from dataclasses import replace
from itertools import permutations
from typing import Final

import pytest
from compiler_planning import OWNER, Step, expects, put, setting
from pyvelo.config.compiler.actions import (
    Blocked,
    Candidate,
    Cost,
    Invalidate,
    Invariant,
    LimitCause,
    Limits,
    Operation,
    Problem,
    Rejection,
    RequireRefresh,
    Witness,
    World,
)
from pyvelo.config.compiler.coverage import Need
from pyvelo.config.compiler.regions import Region
from pyvelo.config.compiler.search import search
from pyvelo.config.compiler.simulate import advance, unmet
from pyvelo.config.compiler.solve import solve
from pyvelo.config.compiler.values import Known

_OLD: Final = setting("enabled")
_NEW: Final = setting("enabled", replace(OWNER, generation=2))
_SPARE: Final = setting("enabled", replace(OWNER, generation=3))
_SELECTION: Final = setting("destination")
_HEALTHY: Final = expects(_SPARE, "healthy")
_RESTORED: Final = expects(_SELECTION, "new")
_BACKUP: Final = Candidate(
    Operation(Step.SWITCH, OWNER),
    (expects(_SELECTION, "old"), _HEALTHY),
    (put(_SELECTION, "spare"),),
    cost=Cost(temporary=1, calls=1),
    cleanup=frozenset({_RESTORED}),
)
_RETIRE: Final = Candidate(
    Operation(Step.RETIRE, OWNER),
    (expects(_SELECTION, "spare"), expects(_OLD, "present")),
    (put(_OLD, "absent"),),
    cost=Cost(irreversible=1, calls=1),
)
_PROVISION: Final = Candidate(
    Operation(Step.PROVISION, replace(OWNER, generation=2)),
    (expects(_OLD, "absent"), expects(_NEW, "absent")),
    (put(_NEW, "present"),),
)
_RESTORE: Final = Candidate(
    Operation(Step.RESTORE, OWNER),
    (expects(_SELECTION, "spare"), expects(_NEW, "present")),
    (put(_SELECTION, "new"),),
)
_SWAP: Final = Problem(
    World(
        {
            _OLD: Known("present"),
            _NEW: Known("absent"),
            _SPARE: Known("healthy"),
            _SELECTION: Known("old"),
        }
    ),
    (_RESTORED, expects(_OLD, "absent"), expects(_NEW, "present")),
    frozenset(),
    (_RESTORE, _RETIRE, _BACKUP, _PROVISION),
    (Invariant(((expects(_OLD, "absent"),), (expects(_NEW, "absent"),))),),
    authorized=frozenset({_BACKUP.operation}),
)


_LIMITS: Final = Limits()


def _blocked(problem: Problem, limits: Limits = _LIMITS) -> Blocked:
    result = solve(problem, limits)
    assert isinstance(result, Blocked)
    return result


def test_exclusive_replacement_restores_and_resumes_from_verified_progress() -> None:
    swap = solve(_SWAP, Limits())
    assert isinstance(swap, Witness)
    assert swap.operations == (
        _BACKUP.operation,
        _RETIRE.operation,
        _PROVISION.operation,
        _RESTORE.operation,
    )
    assert swap.counts.expansions == 4
    state = _SWAP.initial
    for candidate in (_BACKUP, _RETIRE, _PROVISION):
        after = advance(state, candidate)
        assert isinstance(after, World)
        state = after
    assert state.obligations == frozenset({_RESTORED})
    residual = solve(replace(_SWAP, initial=state, goals=()), Limits())
    assert isinstance(residual, Witness)
    assert residual.operations == (_RESTORE.operation,)
    assert (
        _blocked(
            replace(
                _SWAP, goals=_SWAP.goals[1:], candidates=(_BACKUP, _RETIRE, _PROVISION)
            )
        ).reason
        == "no_modeled_path"
    )


def test_missing_health_refused_policy_and_invalid_final_are_distinct() -> None:
    assert (
        _blocked(replace(_SWAP, authorized=frozenset())).reason == "blocked_by_policy"
    )
    unknown = World({s: v for s, v in _SWAP.initial.facts.items() if s != _SPARE})
    missing = _blocked(replace(_SWAP, initial=unknown))
    assert missing.reason == "need_observation"
    assert _HEALTHY in missing.witnesses
    down = World({**_SWAP.initial.facts, _SPARE: Known("unusable")})
    impossible = _blocked(replace(_SWAP, initial=down))
    assert impossible.reason == "no_modeled_path"
    assert _HEALTHY in impossible.witnesses
    prohibited = replace(
        _SWAP, goals=(expects(_OLD, "present"), expects(_NEW, "present"))
    )
    assert _blocked(prohibited).reason == "invalid_final"
    assert (
        _blocked(replace(_SWAP, goals=(_RESTORED, expects(_SELECTION, "old")))).reason
        == "invalid_final"
    )


@pytest.mark.parametrize(
    ("limits", "cause"),
    [
        (Limits(expansions=1), "expansions"),
        (Limits(frontier=0), "frontier"),
        (Limits(region_size=3), "region_size"),
        (Limits(clock=iter((0.0, 3.0)).__next__), "time"),
    ],
)
def test_resource_limits_report_the_exact_cause(
    limits: Limits, cause: LimitCause
) -> None:
    exhausted = _blocked(_SWAP, limits)
    assert exhausted.reason == "search_limit"
    assert exhausted.cause == cause
    assert exhausted.limits == limits
    assert exhausted.witnesses
    assert len(exhausted.operations) == 4


def test_mutual_retirement_explains_both_blockers() -> None:
    left = Candidate(
        _RETIRE.operation, (expects(_NEW, "absent"),), (put(_OLD, "absent"),)
    )
    right = Candidate(
        _PROVISION.operation, (expects(_OLD, "absent"),), (put(_NEW, "absent"),)
    )
    initial = World({_OLD: Known("present"), _NEW: Known("present")})
    goals = (*left.requires, *right.requires)
    result = _blocked(Problem(initial, goals, frozenset(), (left, right)))
    assert result.reason == "no_modeled_path"
    assert set(result.witnesses) >= set(goals)


def test_cheaper_path_to_the_same_state_is_reopened_and_matches_exhaustive_cost() -> (
    None
):
    direct = Candidate(
        _BACKUP.operation,
        (),
        (put(_SELECTION, "new"), put(_NEW, 1)),
        cost=Cost(disruption=1, calls=1),
    )
    prepare = Candidate(_PROVISION.operation, (), (put(_NEW, 1),))
    finish = Candidate(
        _RESTORE.operation, (expects(_NEW, 1),), (put(_SELECTION, "new"),)
    )
    initial = World({})
    goals = (_RESTORED,)
    candidates = (direct, prepare, finish)
    costs: list[Cost] = []
    for order in permutations(candidates):
        state = initial
        cost = Cost()
        for candidate in order:
            after = advance(state, candidate)
            if isinstance(after, Rejection):
                break
            state = after
            cost += candidate.cost
            if not unmet(goals, state):
                costs.append(cost)
                break
    result = search(Region(candidates, goals), initial, Limits())
    assert isinstance(result, Witness)
    assert result.total_cost == min(costs) == Cost(calls=2)
    assert result.operations == (prepare.operation, finish.operation)


def test_direct_choice_skips_the_disruptive_prerequisite() -> None:
    start = Candidate(
        _BACKUP.operation, (), (put(_OLD, 1),), cost=Cost(disruption=1, calls=1)
    )
    using = Candidate(
        _PROVISION.operation, (expects(_OLD, 1),), (put(_SELECTION, "new"),)
    )
    direct = Candidate(
        Operation(Step.SWITCH, replace(OWNER, generation=3)),
        (),
        (put(_SELECTION, "new"),),
    )
    result = solve(
        Problem(
            World({}),
            (_RESTORED,),
            frozenset(),
            (start, using, direct),
            authorized=frozenset({start.operation}),
        ),
        Limits(),
    )
    assert isinstance(result, Witness)
    assert result.operations == (direct.operation,)


def test_failure_at_a_boundary_restarts_before_a_satisfied_guard_is_destroyed() -> None:
    initial = World({_OLD: Known(1), _NEW: Known(0)})
    publish = Candidate(_PROVISION.operation, (expects(_OLD, 1),), (put(_NEW, 1),))
    clear = Candidate(_RETIRE.operation, (), (put(_OLD, 0),))
    repair = Candidate(_RESTORE.operation, (expects(_OLD, 0),), (put(_OLD, 1),))
    problem = Problem(
        initial,
        (expects(_NEW, 1), expects(_OLD, 1)),
        frozenset(),
        (clear, repair, publish),
    )
    witness = solve(problem, Limits())
    assert isinstance(witness, Witness)
    assert witness.operations == (publish.operation,)


def test_failed_neighbor_reopens_only_the_choices_that_can_change_its_result() -> None:
    approved = Operation(Step.PREPARE, OWNER)
    fast = Candidate(_BACKUP.operation, (), (put(_OLD, 1), put(_SELECTION, 0)))
    safe = Candidate(
        approved, (), (put(_OLD, 1), put(_SELECTION, 1)), cost=Cost(calls=2)
    )
    check = Invariant(((expects(_SELECTION, 1),),))
    use = Candidate(
        _PROVISION.operation, (expects(_OLD, 1),), (put(_NEW, 1),), invariants=(check,)
    )
    independent = tuple(
        setting("ports", replace(OWNER, generation=n + 10)) for n in range(80)
    )
    others = tuple(
        Candidate(
            Operation(Step.PUBLISH, replace(OWNER, generation=n + 10)),
            (),
            (put(slot, 1),),
        )
        for n, slot in enumerate(independent)
    )
    goals = (expects(_NEW, 1), *(expects(s, 1) for s in independent))
    result = solve(
        Problem(World({}), goals, frozenset(), (fast, safe, use, *others)),
        Limits(region_size=3),
    )
    assert isinstance(result, Witness)
    assert fast.operation not in result.operations
    assert result.operations.index(approved) < result.operations.index(use.operation)
    assert result.counts.searched_regions >= 2


def test_wait_cannot_disappear_when_external_evidence_is_missing() -> None:
    wait = Candidate(
        Operation("wait", OWNER),
        (_HEALTHY,),
        (RequireRefresh(Need(OWNER.tenant, "edges"), 10),),
    )
    problem = Problem(World({}), (), frozenset(), (wait,))
    assert _blocked(problem).reason == "need_observation"
    result = solve(replace(problem, initial=_SWAP.initial), Limits())
    assert isinstance(result, Witness)
    assert result.conditional_barriers == (1,)
    assert result.publications == 0


def test_broken_invariant_requires_a_repair_without_an_explicit_edit() -> None:
    prepare = Candidate(_PROVISION.operation, (), (put(_NEW, 1),))
    problem = Problem(
        World({_NEW: Known(0)}),
        (),
        frozenset(),
        (prepare,),
        (Invariant(((expects(_NEW, 1),),)),),
    )
    result = solve(problem, Limits())
    assert isinstance(result, Witness)
    assert result.operations == (prepare.operation,)


def test_reopen_a_nonadjacent_producer_to_restore_a_threatened_goal() -> None:
    first = Candidate(Operation(Step.PUBLISH, OWNER), (), (put(_OLD, 1),))
    second = Candidate(_PROVISION.operation, (expects(_OLD, 1),), (put(_NEW, 1),))
    third = Candidate(
        Operation(Step.SWITCH, replace(OWNER, generation=3)),
        (expects(_NEW, 1),),
        (put(_SELECTION, 1), put(_OLD, 0)),
    )
    problem = Problem(
        World({_OLD: Known(0), _NEW: Known(0), _SELECTION: Known(0)}),
        (expects(_OLD, 1), expects(_SELECTION, 1)),
        frozenset(),
        (first, second, third),
    )
    result = solve(problem, Limits())
    assert isinstance(result, Witness)
    assert result.operations == (
        first.operation,
        second.operation,
        third.operation,
        first.operation,
    )


def test_unrelated_denied_action_does_not_explain_an_impossible_goal() -> None:
    problem = Problem(
        World({_NEW: Known(0)}), (expects(_NEW, 1),), frozenset(), (_BACKUP,)
    )
    assert _blocked(problem).reason == "no_modeled_path"


def test_explicit_wait_keeps_its_required_configuration_change() -> None:
    prepare = Candidate(_PROVISION.operation, (), (put(_NEW, 1),))
    wait = Candidate(
        Operation("wait", OWNER),
        (expects(_NEW, 1), _HEALTHY),
        (RequireRefresh(Need(OWNER.tenant, "edges"), 10),),
    )
    problem = Problem(_SWAP.initial, (), frozenset(), (wait, prepare))
    result = solve(problem, Limits())
    assert isinstance(result, Witness)
    assert result.operations == (prepare.operation, wait.operation)


def test_restore_an_initially_satisfied_guard_with_a_downstream_producer() -> None:
    initial = World({_OLD: Known(0), _NEW: Known(0), _SELECTION: Known(0)})
    prepare = Candidate(
        _BACKUP.operation, (expects(_OLD, 0),), (put(_OLD, 1), put(_SELECTION, 1))
    )
    publish = Candidate(
        _PROVISION.operation,
        (expects(_OLD, 1), expects(_SELECTION, 0)),
        (put(_NEW, 1), put(_SELECTION, 1)),
    )
    reset = Candidate(
        Operation(Step.RESTORE, replace(OWNER, generation=3)),
        (expects(_OLD, 1),),
        (put(_SELECTION, 0),),
    )
    problem = Problem(
        initial,
        (expects(_OLD, 1), expects(_NEW, 1), expects(_SELECTION, 1)),
        frozenset(),
        (prepare, publish, reset),
    )
    result = solve(problem, Limits())
    assert isinstance(result, Witness)
    assert result.operations == (prepare.operation, reset.operation, publish.operation)


def test_a_fresh_readiness_check_precedes_retirement_on_the_same_unit() -> None:
    wait = Candidate(
        Operation("wait", OWNER),
        (_HEALTHY,),
        (RequireRefresh(Need(OWNER.tenant, "edges"), 10),),
    )
    retire = replace(_RETIRE, requires=(_HEALTHY,))
    problem = Problem(
        _SWAP.initial, (expects(_OLD, "absent"),), frozenset(), (retire, wait)
    )
    plan = solve(problem, Limits())
    assert isinstance(plan, Witness)
    assert plan.operations == (wait.operation, retire.operation)


def test_verification_keeps_a_producer_needed_only_for_readback() -> None:
    prepare = Candidate(_PROVISION.operation, (), (put(_NEW, 1),))
    publish = Candidate(
        _RESTORE.operation, (), (put(_OLD, 1),), verification=(expects(_NEW, 1),)
    )
    problem = Problem(
        World({_NEW: Known(0), _OLD: Known(0)}),
        (expects(_OLD, 1),),
        frozenset(),
        (publish, prepare),
    )
    plan = solve(problem, Limits())
    assert isinstance(plan, Witness)
    assert plan.operations == (prepare.operation, publish.operation)


def test_invalidated_verification_reports_unknown_on_the_proposed_result() -> None:
    edit = Candidate(
        _RESTORE.operation,
        (),
        (put(_OLD, 1), Invalidate(_NEW)),
        verification=(expects(_NEW, 1),),
    )
    problem = Problem(
        World({_OLD: Known(0), _NEW: Known(1)}),
        (expects(_OLD, 1),),
        frozenset(),
        (edit,),
    )
    assert _blocked(problem).reason == "need_observation"
