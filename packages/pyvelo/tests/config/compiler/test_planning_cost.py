from dataclasses import replace
from time import monotonic

import pytest
from compiler_examples import limited, load_reading, positioned
from compiler_planning import OWNER, Step, expects, put, rollout, setting
from compiler_readings import CONTRACT, TENANT
from pyvelo.config.compiler.actions import (
    Blocked,
    Candidate,
    Invalidate,
    Limits,
    Operation,
    Problem,
    Witness,
    World,
)
from pyvelo.config.compiler.dag import check_dag, to_dag
from pyvelo.config.compiler.ground import ground
from pyvelo.config.compiler.keys import Entity, Facet, Field, Key, Layer, Member, Slot
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.solve import prepare, solve
from pyvelo.config.compiler.values import Known


def _extra(count: int, width: int) -> dict[Slot, Known]:
    owners = (
        Entity(TENANT, Key("Edge", f"other-{index}"), 1) for index in range(count)
    )
    paths = [(Field("ports"), Member(str(i)), Field("enabled")) for i in range(width)]
    return {
        Slot(owner, Layer.LOCAL, path, Facet.VALUE): Known(1)
        for owner in owners
        for path in paths
    }


def test_only_threatened_protections_enter_the_search_state() -> None:
    child = setting("enabled")
    other = setting("address", replace(OWNER, generation=2))
    goal = setting("mode")
    edit = Candidate(
        Operation(Step.PUBLISH, OWNER), (), (Invalidate(OWNER), put(goal, 1))
    )
    problem = Problem(
        World({child: Known(1), other: Known(0)}),
        (expects(goal, 1),),
        frozenset({child, other}),
        (edit,),
    )
    domain = prepare(problem, Limits())
    assert isinstance(domain, Problem)
    assert set(domain.initial.facts) == {child}
    assert expects(child, 1) in domain.goals
    assert isinstance(solve(problem, Limits()), Blocked)


def _plan(problem: Problem, steps: int) -> None:
    start = monotonic()
    answer = solve(problem, Limits())
    assert isinstance(answer, Witness)
    assert answer.publications == steps
    assert not answer.counts.expansions
    assert not check_dag(problem, to_dag(answer))
    assert monotonic() - start < 5


@pytest.mark.slow
def test_independent_rollout_does_not_copy_unrelated_facts_per_save() -> None:
    problem = rollout(198)
    facts = _extra(2000, 50)
    expanded = World({**problem.initial.facts, **facts})
    _plan(replace(problem, initial=expanded, protected=frozenset(facts)), 200)


@pytest.mark.slow
async def test_unrelated_edges_stay_out_of_the_two_publication_plan() -> None:
    reading = await load_reading()
    graph = limited(reading, 3)
    extra = _extra(2000, 56)
    graph = replace(graph, facts={**graph.facts, **extra})
    caps = replace(CONTRACT, variants=frozenset({"allocate_group", "publish_firewall"}))
    start = monotonic()
    problem = ground(reconcile(positioned(), graph, reading.base), graph, caps)
    assert monotonic() - start < 15
    assert not any(s in problem.initial.facts for s in extra)
    _plan(problem, 2)
