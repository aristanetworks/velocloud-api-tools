from dataclasses import replace
from typing import Final

from compiler_examples import (
    ADDRESSES,
    NEW,
    PREFIX,
    PROFILE,
    claim_for,
    create_group,
    limited,
    load_reading,
    positioned,
)
from compiler_graphs import EMPTY
from compiler_planning import OWNER, expects, put, setting
from compiler_readings import CONTRACT
from pyvelo.config.compiler.actions import (
    Bind,
    Blocked,
    Candidate,
    Invalidate,
    Invariant,
    Limits,
    Operation,
    Problem,
    Rejection,
    Witness,
    World,
)
from pyvelo.config.compiler.claims import Equals, ExactMembers
from pyvelo.config.compiler.coverage import Membership, Unit
from pyvelo.config.compiler.dag import check_dag, to_dag
from pyvelo.config.compiler.ground import ground
from pyvelo.config.compiler.keys import Facet, Field, Layer, Member
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.regions import close
from pyvelo.config.compiler.simulate import advance, unmet
from pyvelo.config.compiler.solve import solve
from pyvelo.config.compiler.values import Known, Unknown

_CAPS: Final = replace(
    CONTRACT, variants=frozenset({"allocate_group", "edit_group", "publish_firewall"})
)


async def test_first_rule_requires_both_group_outputs_and_preserves_other_rows() -> (
    None
):
    reading = await load_reading()
    graph = limited(reading, 3)
    changes = reconcile(positioned(), graph, reading.base)
    problem = ground(changes, graph, _CAPS)
    assert not problem.issues
    assert len(problem.candidates) == 2
    create_group, insert = problem.candidates
    assert create_group.operation == Operation("allocate_group", NEW)
    assert insert.operation == Operation("publish_firewall", PROFILE)
    assert isinstance(insert.unit, Unit)
    assert reading.source in problem.protected
    assert reading.source in insert.reads
    assert {Bind(NEW, "numeric_id"), Bind(NEW, "logical_id")} <= set(insert.requires)
    assert isinstance(advance(problem.initial, insert), Rejection)
    created = advance(problem.initial, create_group)
    assert isinstance(created, World)
    final = advance(created, insert)
    assert isinstance(final, World)
    assert not unmet(problem.goals, final)
    plan = solve(problem, Limits())
    assert isinstance(plan, Witness)
    assert plan.operations == (create_group.operation, insert.operation)
    dag = to_dag(plan)
    assert dag.nodes[2].deps == (1,)
    assert not check_dag(problem, dag)
    order = replace(reading.source, path=reading.source.path[:4], facet=Facet.ORDER)
    old = problem.initial.facts[order]
    assert isinstance(old, Known)
    assert isinstance(old.value, tuple)
    assert final.facts[order] == Known((Member("added"), *old.value))
    assert reading.edges <= {
        s.owner for s in changes.impact.changed if s.layer == Layer.EFFECTIVE
    }
    assert changes.impact.changed <= create_group.writes | insert.writes


async def test_shared_group_edit_and_release_do_not_publish_a_firewall() -> None:
    reading = await load_reading()
    graph = reading.graph
    intent = replace(EMPTY, claims=(claim_for(ADDRESSES, ExactMembers((PREFIX,))),))
    edit = reconcile(intent, graph, reading.base)
    problem = ground(edit, graph, _CAPS)
    (candidate,) = problem.candidates
    assert candidate.operation.variant == "edit_group"
    assert reading.source in candidate.reads
    assert reading.source in problem.protected
    assert reading.edges <= candidate.footprint.verify_scopes
    assert not ground(reconcile(EMPTY, graph, reading.base), graph, _CAPS).candidates
    assert not ground(edit, graph, CONTRACT).candidates
    hidden = ground(edit, replace(graph, coverage=()), _CAPS)
    assert hidden.issues[0].code == "need_observation"
    assert len(hidden.missing) > 1
    assert not hidden.candidates


def test_close_adds_alternatives_and_restoration_for_an_initially_satisfied_goal() -> (
    None
):
    selection, target, prerequisite = (
        setting("mode"),
        setting("enabled"),
        setting("ports"),
    )
    shared_consumer = setting("rules")
    initial = World({selection: Known("old"), shared_consumer: Known(1)})
    select = expects(selection, "old")
    expose = Candidate(
        Operation("publish", OWNER), (), (put(target, 1), put(selection, "spare"))
    )
    alternate = Candidate(Operation("prepare", OWNER), (), (put(target, 1),))
    restore_selection = Candidate(
        Operation("restore", OWNER),
        (expects(prerequisite, 1),),
        (put(selection, "old"),),
    )
    prepare = Candidate(Operation("switch", OWNER), (), (put(prerequisite, 1),))
    unrelated = Candidate(Operation("detach", OWNER), (), (put(setting("tag"), 1),))
    problem = Problem(
        initial,
        (expects(target, 1), select),
        frozenset({shared_consumer}),
        (expose, alternate, restore_selection, prepare, unrelated),
    )
    threatened = close(problem)
    assert set(threatened.candidates) == {expose, alternate, restore_selection, prepare}
    assert shared_consumer in threatened.protected


async def test_no_producer_for_an_unapproved_or_incomplete_change() -> None:
    reading = await load_reading()
    graph = limited(reading, 1)
    changes = reconcile(positioned(), graph, reading.base)
    assert changes.blocked
    held = ground(changes, graph, _CAPS)
    assert held.issues
    assert not held.candidates
    missing = ground(changes, replace(graph, revision=graph.revision + 1), _CAPS)
    assert missing.issues[0].code == "need_observation"


def test_preserve_early_repairs_and_restore_invalidated_bindings() -> None:
    binding = Bind(NEW, "logical_id")
    first, second = setting("mode"), setting("enabled")
    repair = Candidate(Operation("prepare", OWNER), (), (put(first, 1),))
    replace_binding = Candidate(Operation("restore", OWNER), (), (binding,))
    check = Invariant(((expects(first, 1),),))
    edit = Candidate(
        Operation("switch", OWNER),
        (),
        (put(second, 1), Invalidate(NEW)),
        invariants=(check,),
    )
    initial = World({}, frozenset({binding}))
    problem = Problem(
        initial,
        (binding, expects(second, 1)),
        frozenset(),
        (edit, repair, replace_binding),
    )
    assert close(problem).candidates == problem.candidates
    assert close(replace(problem, goals=(), invariants=(check,))).candidates == (
        repair,
    )


async def test_rule_removal_retires_the_previous_effective_references() -> None:
    reading = await load_reading()
    slot = replace(
        reading.source,
        path=(Field("segments"), Member("global"), *reading.source.path[2:4]),
        facet=Facet.MEMBER,
    )
    changes = reconcile(
        replace(EMPTY, claims=(claim_for(slot, ExactMembers(())),)),
        reading.graph,
        reading.base,
    )
    problem = ground(changes, reading.graph, _CAPS)
    (action,) = problem.candidates
    removed = {s for s in changes.impact.removed if s.layer == Layer.EFFECTIVE}
    assert removed
    final = advance(problem.initial, action)
    assert isinstance(final, World)
    assert removed <= action.footprint.verify_scopes
    assert all(not isinstance(final.facts.get(s), Known) for s in removed)


async def test_reversing_claims_preserves_the_guarded_witness() -> None:
    reading = await load_reading()
    graph = limited(reading, 3)
    forward = positioned()
    reverse = replace(forward, claims=tuple(reversed(forward.claims)))
    plans = tuple(
        solve(ground(reconcile(intent, graph, reading.base), graph, _CAPS), Limits())
        for intent in (forward, reverse)
    )
    assert isinstance(plans[0], Witness)
    assert plans[0] == plans[1]


async def test_stale_group_population_blocks_a_previously_proved_allocation() -> None:
    reading = await load_reading()
    graph = limited(reading, 3)
    changes = reconcile(positioned(), graph, reading.base)
    problem = ground(changes, graph, _CAPS)
    allocate, _ = problem.candidates
    population = Membership(NEW.tenant, "address_groups")
    stale = advance(
        problem.initial,
        Candidate(Operation("publish", PROFILE), (), (Invalidate(population),)),
    )
    assert isinstance(stale, World)
    result = advance(stale, allocate)
    assert isinstance(result, Rejection)
    assert result.reason == "need_observation"


async def test_a_held_unknown_entry_reports_the_missing_observation() -> None:
    reading = await load_reading()
    intent = replace(EMPTY, claims=(claim_for(ADDRESSES, ExactMembers((PREFIX,))),))
    slot = replace(ADDRESSES, owner=reading.base.bindings[0].external)
    graph = replace(
        reading.graph, facts={**reading.graph.facts, slot: Unknown("unread")}
    )
    changes = reconcile(intent, graph, reading.base)
    result = solve(ground(changes, graph, _CAPS), Limits())
    assert isinstance(result, Blocked)
    assert result.reason == "need_observation"
    assert any(n.population == "address_groups" for n in result.missing)


async def test_checked_allocations_preserve_other_reserved_names() -> None:
    reading = await load_reading()
    first = create_group()
    other = replace(NEW, key=replace(NEW.key, alias="third"))
    second = tuple(
        replace(
            c,
            address=replace(c.address, owner=other.key),
            predicate=Equals("Third")
            if c.address.path == (Field("name"),)
            else c.predicate,
        )
        for c in first.claims
    )
    intent = replace(
        first,
        claims=(*first.claims, *second),
        lifecycle=(*first.lifecycle, replace(first.lifecycle[0], key=other.key)),
    )
    changes = reconcile(intent, reading.graph, reading.base)
    assert not changes.blocked
    problem = ground(changes, reading.graph, _CAPS)
    witness = solve(problem, Limits())
    assert isinstance(witness, Witness)
    assert witness.publications == 2
