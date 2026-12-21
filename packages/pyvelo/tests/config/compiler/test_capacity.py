from dataclasses import replace

from compiler_examples import (
    ADDRESSES,
    PREFIX,
    claim_for,
    limited,
    load_reading,
    positioned,
)
from compiler_graphs import EMPTY
from compiler_readings import CONTRACT
from pyvelo.config.compiler.actions import Blocked, Limits, Rejection, Witness, World
from pyvelo.config.compiler.claims import ExactMembers
from pyvelo.config.compiler.ground import ground
from pyvelo.config.compiler.keys import Facet, Field, Layer, Slot
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.simulate import advance
from pyvelo.config.compiler.solve import solve
from pyvelo.config.compiler.values import Known


async def test_missing_capacity_is_distinct_from_exceeding_a_known_limit() -> None:
    reading = await load_reading()
    for graph, reason in (
        (reading.graph, "need_observation"),
        (limited(reading, 1), "invalid_final"),
    ):
        changes = reconcile(positioned(), graph, reading.base)
        result = solve(ground(changes, graph, CONTRACT), Limits())
        assert isinstance(result, Blocked)
        assert result.reason == reason
        assert not result.counts.candidates
        if reason == "need_observation":
            (issue,) = result.issues
            assert issue.code == "unknown_group_limit"
            assert {s.owner for s in issue.slots} == reading.edges


async def test_rule_growth_pins_capacity_on_each_affected_consumer() -> None:
    reading = await load_reading()
    graph = limited(reading, 2)
    caps = replace(CONTRACT, variants=frozenset({"allocate_group", "publish_firewall"}))
    problem = ground(reconcile(positioned(), graph, reading.base), graph, caps)
    assert isinstance(solve(problem, Limits()), Witness)
    create, publish = problem.candidates
    state = advance(problem.initial, create)
    assert isinstance(state, World)
    capacities = {
        s
        for s in state.facts
        if isinstance(s, Slot) and s.path == (Field("group_limit"),)
    }
    assert {s.owner for s in capacities} == reading.edges
    for slot in capacities:
        facts = dict(state.facts)
        del facts[slot]
        missing = advance(replace(state, facts=facts), publish)
        assert isinstance(missing, Rejection)
        assert missing.reason == "need_observation"
        for cap in (1, 3):
            facts[slot] = Known(cap)
            assert isinstance(advance(replace(state, facts=facts), publish), Rejection)
    assert capacities == publish.footprint.capacity_claims


async def test_edit_with_unchanged_group_usage_needs_no_capacity_read() -> None:
    reading = await load_reading()
    intent = replace(EMPTY, claims=(claim_for(ADDRESSES, ExactMembers((PREFIX,))),))
    caps = replace(CONTRACT, variants=frozenset({"edit_group"}))
    changes = reconcile(intent, reading.graph, reading.base)
    plan = solve(ground(changes, reading.graph, caps), Limits())
    assert isinstance(plan, Witness)
    (edit,) = plan.occurrences
    assert not edit.candidate.footprint.capacity_claims


async def test_one_proven_overflow_blocks_even_with_another_limit_unread() -> None:
    reading = await load_reading()
    known, unknown = reading.edges
    slot = Slot(known, Layer.LOCAL, (Field("group_limit"),), Facet.VALUE)
    graph = replace(reading.graph, facts={**reading.graph.facts, slot: Known(1)})
    changes = reconcile(positioned(), graph, reading.base)
    result = solve(ground(changes, graph, CONTRACT), Limits())
    assert isinstance(result, Blocked)
    assert {i.code: i.slots for i in result.issues} == {
        "group_budget": (slot,),
        "unknown_group_limit": (replace(slot, owner=unknown),),
    }
    assert result.reason == "invalid_final"
    incomplete = replace(graph, coverage=())
    blocked = solve(ground(changes, incomplete, CONTRACT), Limits())
    assert isinstance(blocked, Blocked)
    assert blocked.reason == "need_observation"
