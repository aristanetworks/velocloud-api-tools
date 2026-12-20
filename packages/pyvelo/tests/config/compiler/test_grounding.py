from dataclasses import replace
from typing import Final

from compiler_examples import (
    ADDRESSES,
    NEW,
    PREFIX,
    PROFILE,
    claim_for,
    limited,
    load_reading,
    positioned,
)
from compiler_graphs import EMPTY
from compiler_planning import OWNER, expects, put, setting
from compiler_readings import CONTRACT
from pyvelo.config.compiler.actions import (
    Bind,
    Candidate,
    Operation,
    Problem,
    Rejection,
    World,
)
from pyvelo.config.compiler.claims import ExactMembers
from pyvelo.config.compiler.coverage import Unit
from pyvelo.config.compiler.ground import close, ground
from pyvelo.config.compiler.keys import Facet, Layer, Member
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.simulate import advance, unmet
from pyvelo.config.compiler.values import Known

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
