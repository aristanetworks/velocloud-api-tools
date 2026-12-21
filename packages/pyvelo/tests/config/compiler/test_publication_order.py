from collections.abc import Callable
from dataclasses import replace
from itertools import permutations
from typing import Final
from uuid import UUID

import pytest
from compiler_examples import ADDRESSES, PREFIX, claim_for, create_group, load_reading
from compiler_graphs import EMPTY, covered
from compiler_planning import Step
from compiler_readings import CONTRACT, TENANT
from pyvelo.config.compiler.actions import (
    Blocked,
    Candidate,
    Condition,
    Cost,
    Footprint,
    Limits,
    Operation,
    Problem,
    Rejection,
    Set,
    Witness,
    World,
)
from pyvelo.config.compiler.baseline import Baseline, Binding
from pyvelo.config.compiler.claims import Equals, ExactMembers, Missing
from pyvelo.config.compiler.coverage import Membership, Unit
from pyvelo.config.compiler.dag import check_dag, to_dag
from pyvelo.config.compiler.envelopes import Witness as ModuleWitness
from pyvelo.config.compiler.graph import Observations
from pyvelo.config.compiler.ground import ground
from pyvelo.config.compiler.keys import (
    Entity,
    External,
    Facet,
    Field,
    Key,
    Layer,
    Member,
    Slot,
)
from pyvelo.config.compiler.queries import module_need
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.simulate import advance, unmet
from pyvelo.config.compiler.solve import solve
from pyvelo.config.compiler.values import Known
from pyvelo.core.identity import ProfileId, ProfileIdentity

_CAPS: Final = replace(
    CONTRACT, variants=frozenset({"allocate_group", "publish_firewall"})
)


def _allocations(size: int) -> Problem:
    intent = create_group(size=size)
    graph = covered()
    return ground(reconcile(intent, graph, Baseline(TENANT, 1)), graph, _CAPS)


def _firewalls(size: int) -> Problem:
    graph = covered(*(module_need(TENANT, ProfileId(i)) for i in range(1, size + 1)))
    observations = Observations(graph.revision, CONTRACT.release)
    bindings = []
    claims = []
    witnesses = []
    path = (Field("segments"), Member("global"), Field("firewall"), Field("outbound"))
    for i, read in enumerate(graph.coverage[-size:], 1):
        owner = Entity(TENANT, Key("Profile", f"owner-{i:03}"), 1)
        bindings.append(
            Binding(
                owner, External(TENANT, ProfileIdentity("<selector>", i, UUID(int=i)))
            )
        )
        unit = Unit(TENANT, i, i)
        witnesses.append(ModuleWitness(unit, "1"))
        origin = observations.witness(read, i, (), unit)
        order = Slot(owner, Layer.PROFILE, path, Facet.ORDER)
        rule = Member("existing")
        row = replace(order, path=(*path, rule), facet=Facet.MEMBER)
        action = replace(row, path=(*row.path, Field("action")), facet=Facet.VALUE)
        observations.record(
            Slot(owner, Layer.PROFILE, (), Facet.EXISTS), Known(value=True), origin
        )
        observations.record(order, Known((rule,)), origin)
        observations.record(row, Known(value=True), origin)
        observations.record(action, Known("allow"), origin)
        observations.collections[order] = (row,)
        claims.append(claim_for(action, Equals("drop")))
    graph = replace(
        graph,
        facts=observations.facts,
        collections=observations.collections,
        derivations=observations.derivations,
        evidence=observations.evidence,
        witnesses=tuple(witnesses),
    )
    base = Baseline(TENANT, 1, tuple(bindings))
    return ground(
        reconcile(replace(EMPTY, claims=tuple(claims)), graph, base), graph, _CAPS
    )


@pytest.mark.parametrize("build", [_allocations, _firewalls])
def test_independent_saves_have_one_stable_order_without_search(
    build: Callable[[int], Problem],
) -> None:
    problem = build(200)
    assert not problem.issues
    assert len(problem.candidates) == 200
    plan = solve(problem, Limits())
    assert isinstance(plan, Witness)
    assert plan.publications == 200
    assert plan.counts.searched_regions == plan.counts.expansions == 0
    assert not check_dag(problem, to_dag(plan))
    assert (
        solve(
            replace(problem, candidates=tuple(reversed(problem.candidates))), Limits()
        )
        == plan
    )


@pytest.mark.parametrize("build", [_allocations, _firewalls])
def test_shared_evidence_keeps_the_selected_legal_order(
    build: Callable[[int], Problem],
) -> None:
    problem = build(3)
    legal = []
    for order in permutations(problem.candidates):
        state = problem.initial
        for action in order:
            after = advance(state, action)
            if isinstance(after, Rejection):
                break
            state = after
        else:
            if not unmet(problem.goals, state):
                legal.append(tuple(c.operation for c in order))
    assert len(legal) == 6
    plan = solve(problem, Limits())
    assert isinstance(plan, Witness)
    assert plan.operations == min(legal, key=lambda ops: tuple(op.key for op in ops))
    assert plan.searched_regions == 0
    dag = to_dag(plan)
    assert all(i - 1 in dag.nodes[i].deps for i in (2, 3))


def _reservation(action: Candidate) -> Condition:
    return next(
        c for c in action.requires if isinstance(c, Condition) and c.evidence_need
    )


def test_unverified_absence_requires_the_other_allocation_to_go_first() -> None:
    problem = _allocations(2)
    first, second = problem.candidates
    reserved = _reservation(second)
    assert reserved.predicate == Missing()
    assert reserved.slot in first.footprint.verify_scopes
    unchecked = replace(
        first,
        footprint=replace(
            first.footprint,
            verify_scopes=first.footprint.verify_scopes - {reserved.slot},
        ),
    )
    after = advance(problem.initial, unchecked)
    assert isinstance(after, World)
    assert unmet(second.requires, after) == (reserved,)
    constrained = replace(problem, candidates=(unchecked, second))
    plan = solve(constrained, Limits())
    assert isinstance(plan, Witness)
    assert plan.operations == (second.operation, first.operation)
    assert not check_dag(constrained, to_dag(plan))
    assert plan.searched_regions == 1


def test_verifying_another_allocation_cannot_restore_a_stale_absence() -> None:
    problem = _allocations(2)
    first, second = problem.candidates
    reserved = _reservation(second)
    assert reserved.evidence_need is not None
    population = reserved.evidence_need.membership
    current = _reservation(first)
    stale = replace(
        problem.initial,
        stale=frozenset({population}),
        renewed=frozenset({(current.slot, population)}),
    )
    renewed = advance(stale, first)
    assert isinstance(renewed, World)
    assert unmet(second.requires, renewed) == (reserved,)
    result = solve(replace(problem, initial=stale), Limits())
    assert isinstance(result, Blocked)
    assert result.reason == "need_observation"


def test_alternative_population_writes_choose_only_the_cheaper_save() -> None:
    population = Membership(TENANT, "edges")
    empty = frozenset()
    actions = tuple(
        Candidate(
            Operation(Step.PUBLISH, Entity(TENANT, Key("Profile", f"owner-{i}"), 1)),
            (),
            (Set(population, Known(empty)),),
            Footprint(write_scopes=frozenset({population})),
            cost=Cost(calls=cost),
        )
        for i, cost in enumerate((2, 1))
    )
    problem = Problem(
        World({}), (Condition(population, Equals(empty)),), frozenset(), actions
    )
    result = solve(problem, Limits())
    assert isinstance(result, Witness)
    assert result.operations == (actions[1].operation,)


def test_module_proofs_on_independent_goals_do_not_force_a_search() -> None:
    problem = _firewalls(65)
    goals = tuple(
        replace(guard, evidence_need=module_need(TENANT, ProfileId(i)))
        for i, guard in enumerate(problem.goals, 1)
        if isinstance(guard, Condition)
    )
    assert len(goals) == 65
    plan = solve(replace(problem, goals=goals), Limits())
    assert isinstance(plan, Witness)
    assert plan.publications == 65
    assert plan.searched_regions == 0


async def test_a_population_reader_can_share_the_checked_allocation_order() -> None:
    reading = await load_reading()
    allocations = create_group(size=64)
    edit = claim_for(ADDRESSES, ExactMembers((PREFIX,)))
    intent = replace(allocations, claims=(*allocations.claims, edit))
    changes = reconcile(intent, reading.graph, reading.base)
    caps = replace(CONTRACT, variants=frozenset({"allocate_group", "edit_group"}))
    problem = ground(changes, reading.graph, caps)
    assert len(problem.candidates) == 65
    plan = solve(problem, Limits())
    assert isinstance(plan, Witness)
    assert plan.publications == 65
    assert plan.searched_regions == 0
    assert not check_dag(problem, to_dag(plan))
    reversed_actions = tuple(reversed(problem.candidates))
    assert solve(replace(problem, candidates=reversed_actions), Limits()) == plan
