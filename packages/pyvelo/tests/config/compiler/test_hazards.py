from dataclasses import replace
from itertools import permutations

from compiler_planning import OWNER, Step, expects, put, setting
from compiler_readings import TENANT
from pyvelo.config.compiler.actions import (
    Bind,
    Blocked,
    Candidate,
    Condition,
    Footprint,
    Invalidate,
    Limits,
    Operation,
    Problem,
    Witness,
    World,
)
from pyvelo.config.compiler.claims import Equals
from pyvelo.config.compiler.coverage import Membership, Range
from pyvelo.config.compiler.dag import Dag, check_dag, to_dag
from pyvelo.config.compiler.simulate import advance, unmet
from pyvelo.config.compiler.solve import solve
from pyvelo.config.compiler.values import Known


def _orders(problem: Problem, count: int) -> Dag:
    witness = solve(problem, Limits())
    assert isinstance(witness, Witness)
    graph = to_dag(witness)
    assert not check_dag(problem, graph)
    finals: list[World] = []
    for order in permutations(graph.nodes):
        seen: set[int] = set()
        state = problem.initial
        for index in order:
            visit = graph.nodes[index]
            if not seen.issuperset(visit.deps):
                break
            seen.add(index)
            proposed = advance(state, visit.candidate)
            assert isinstance(proposed, World)
            state = proposed
        else:
            assert not unmet(problem.goals, state)
            assert not state.obligations
            finals.append(state)
    assert len(finals) == count
    assert len(set(finals)) == 1
    return graph


def test_negative_membership_read_precedes_invalidation() -> None:
    population = Membership(TENANT, "edges")
    users = Range(population, "lan")
    no_users = Condition(users, Equals(frozenset()))
    target, assignment = setting("vlans"), setting("profile")
    retire = Candidate(Operation(Step.RETIRE, OWNER), (no_users,), (put(target, 0),))
    move = Candidate(
        Operation(Step.PUBLISH, replace(OWNER, generation=2)),
        (),
        (put(assignment, 1), Invalidate(population)),
    )
    problem = Problem(
        World({users: Known(frozenset())}),
        (expects(target, 0), expects(assignment, 1)),
        frozenset(),
        (retire, move),
    )
    dag = _orders(problem, 1)
    assert dag.nodes[2].deps == (1,)
    broken = replace(dag, nodes={1: dag.nodes[1], 2: replace(dag.nodes[2], deps=())})
    assert check_dag(problem, broken)


def test_both_independent_producers_precede_their_consumer() -> None:
    left, right, joined = setting("source"), setting("destination"), setting("ports")
    first = Candidate(Operation(Step.PREPARE, OWNER), (), (put(left, 1),))
    second = Candidate(
        Operation(Step.PREPARE, replace(OWNER, generation=2)), (), (put(right, 1),)
    )
    consume = Candidate(
        Operation(Step.PUBLISH, replace(OWNER, generation=3)),
        (expects(left, 1), expects(right, 1)),
        (put(joined, 1),),
    )
    problem = Problem(
        World({}), (expects(joined, 1),), frozenset(), (consume, second, first)
    )
    joint = _orders(problem, 2)
    assert joint.nodes[3].deps == (1, 2)
    assert check_dag(
        problem,
        replace(joint, nodes={**joint.nodes, 1: replace(joint.nodes[1], deps=(3,))}),
    )
    assert check_dag(problem, replace(joint, terminal_goals=()))
    assert check_dag(
        problem, replace(joint, nodes={1: joint.nodes[1], 2: joint.nodes[2]})
    )


def test_rebinding_visits_one_unit_twice_with_different_readings() -> None:
    targets, rule = setting("vlans"), setting("destination")
    old = frozenset({"old"})
    both = frozenset({"old", "new"})
    new = frozenset({"new"})
    prepare = Candidate(
        Operation(Step.PREPARE, OWNER), (expects(targets, old),), (put(targets, both),)
    )
    switch = Candidate(
        Operation(Step.SWITCH, replace(OWNER, generation=2)),
        (expects(targets, both), expects(rule, "old")),
        (put(rule, "new"),),
    )
    retire = Candidate(
        Operation(Step.RETIRE, OWNER),
        (expects(rule, "new"), expects(targets, both)),
        (put(targets, new),),
    )
    problem = Problem(
        World({targets: Known(old), rule: Known("old")}),
        (expects(targets, new), expects(rule, "new")),
        frozenset(),
        (retire, switch, prepare),
        authorized=frozenset({retire.operation}),
    )
    repeated = _orders(problem, 1)
    assert repeated.nodes[3].unit == repeated.nodes[1].unit
    assert repeated.nodes[3].deps == (1, 2)
    assert expects(targets, old) in repeated.nodes[1].expected_before
    assert expects(targets, both) in repeated.nodes[3].expected_before
    impossible = solve(replace(problem, candidates=(switch, retire)), Limits())
    assert isinstance(impossible, Blocked)


def test_direct_binding_dependency_survives_an_intervening_publication() -> None:
    output = Bind(OWNER, "logical_id")
    allocated = setting("enabled")
    complete = setting("address")
    use = setting("destination")
    create = Candidate(
        Operation(Step.PROVISION, OWNER), (), (output, put(allocated, 1))
    )
    populate = Candidate(
        Operation(Step.PUBLISH, OWNER), (expects(allocated, 1),), (put(complete, 1),)
    )
    consume = Candidate(
        Operation(Step.SWITCH, replace(OWNER, generation=2)),
        (output, expects(complete, 1)),
        (put(use, 1),),
    )
    problem = Problem(
        World({}), (expects(use, 1),), frozenset(), (consume, populate, create)
    )
    dag = _orders(problem, 1)
    assert dag.nodes[3].deps == (1, 2)
    assert check_dag(
        problem, replace(dag, nodes={**dag.nodes, 3: replace(dag.nodes[3], deps=(2,))})
    )


def test_verification_capacity_and_opaque_access_keep_serial_order() -> None:
    first, second = setting("source"), setting("destination")
    other = replace(OWNER, generation=2)
    for earlier, later in (
        (Footprint(verify_scopes=frozenset({second})), Footprint()),
        (
            Footprint(capacity_claims=frozenset({first})),
            Footprint(capacity_claims=frozenset({first})),
        ),
        (Footprint(opaque=True), Footprint()),
    ):
        one = Candidate(Operation(Step.PUBLISH, OWNER), (), (put(first, 1),), earlier)
        two = Candidate(Operation(Step.PUBLISH, other), (), (put(second, 1),), later)
        problem = Problem(
            World({}), (expects(first, 1), expects(second, 1)), frozenset(), (one, two)
        )
        assert _orders(problem, 1).nodes[2].deps == (1,)


def test_binding_producer_cannot_cross_an_earlier_invalidation() -> None:
    binding = Bind(OWNER, "logical_id")
    clear = Candidate(
        Operation(Step.DETACH, replace(OWNER, generation=2)),
        (),
        (Invalidate(OWNER), put(setting("ports", replace(OWNER, generation=2)), 1)),
    )
    restore = Candidate(Operation(Step.RESTORE, OWNER), (), (binding,))
    problem = Problem(
        World({}, frozenset({binding})),
        (binding, expects(setting("ports", replace(OWNER, generation=2)), 1)),
        frozenset(),
        (clear, restore),
    )
    assert _orders(problem, 1).nodes[2].deps == (1,)


def test_capacity_and_cleanup_only_scopes_overlap_child_changes() -> None:
    other = replace(OWNER, generation=2)
    spare = replace(OWNER, generation=3)
    left, right, child = (
        setting("source", other),
        setting("destination", spare),
        setting("ports"),
    )
    clean = Condition(OWNER, Equals(1))
    one = Candidate(
        Operation(Step.PUBLISH, other), (), (put(left, 1),), cleanup=frozenset({clean})
    )
    two = Candidate(
        Operation(Step.PUBLISH, spare), (), (put(right, 1), Invalidate(child))
    )
    problem = Problem(
        World({OWNER: Known(1)}),
        (expects(left, 1), expects(right, 1)),
        frozenset(),
        (one, two),
        authorized=frozenset({one.operation}),
    )
    assert _orders(problem, 1).nodes[2].deps == (1,)
    whole = replace(
        one,
        cleanup=frozenset(),
        footprint=Footprint(capacity_claims=frozenset({OWNER})),
    )
    part = replace(
        two,
        effects=(put(right, 1),),
        footprint=Footprint(capacity_claims=frozenset({child})),
    )
    assert _orders(replace(problem, candidates=(whole, part)), 1).nodes[2].deps == (1,)
