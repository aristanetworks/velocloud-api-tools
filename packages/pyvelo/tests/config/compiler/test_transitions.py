from dataclasses import replace

import pytest
from compiler_planning import OWNER, Step, expects, put, setting
from compiler_readings import TENANT
from pyvelo.config.compiler.actions import (
    Candidate,
    Condition,
    Invalidate,
    Invariant,
    Operation,
    Rejection,
    Remove,
    RequireRefresh,
    Set,
    Truth,
    World,
)
from pyvelo.config.compiler.claims import Equals, Missing
from pyvelo.config.compiler.coverage import Need, Range
from pyvelo.config.compiler.simulate import advance, evaluate
from pyvelo.config.compiler.values import Known


def test_incomplete_population_cannot_authorize_retirement_or_allocation() -> None:
    need = Need(TENANT, "address_groups")
    users = Range(need.membership, "firewall")
    no_users = Condition(users, Equals(frozenset()), evidence_need=need)
    target = setting("address_group")
    missing = Condition(target, Missing(), evidence_need=need)
    partial = World({})
    delete = Candidate(Operation(Step.RETIRE, OWNER), (no_users,), (Remove(target),))
    create_if_missing = Candidate(
        Operation(Step.PROVISION, OWNER), (missing,), (put(target, value=True),)
    )
    assert evaluate(no_users, partial) is Truth.UNKNOWN
    for action in (delete, create_if_missing):
        result = advance(partial, action)
        assert isinstance(result, Rejection)
        assert result.reason == "need_observation"
        assert isinstance(result.requirements[0], Condition)
        assert result.requirements[0].evidence_need == need
    complete = World({users: Known(frozenset()), target: Known(value=True)})
    assert evaluate(missing, complete) is Truth.FALSE
    retired = advance(complete, delete)
    assert isinstance(retired, World)
    assert evaluate(missing, retired) is Truth.TRUE
    assert advance(retired, create_if_missing) == complete
    changed = advance(complete, replace(delete, effects=(Invalidate(need.membership),)))
    assert isinstance(changed, World)
    assert evaluate(no_users, changed) is Truth.UNKNOWN


def test_validate_joint_port_and_target_save_only_after_both_edits() -> None:
    vlans, port = setting("vlans"), setting("ports")
    complete = World({vlans: Known("old"), port: Known("old")})
    match = Invariant(
        tuple((expects(vlans, key), expects(port, key)) for key in ("old", "new"))
    )
    combined_edit = Candidate(
        Operation(Step.PUBLISH, OWNER),
        (),
        (put(vlans, "new"), put(port, "new")),
        invariants=(match,),
    )
    for effect in combined_edit.effects:
        rejected = advance(complete, replace(combined_edit, effects=(effect,)))
        assert isinstance(rejected, Rejection)
        assert rejected.reason == "invalid_postimage"
    assert advance(complete, combined_edit) == World(
        {vlans: Known("new"), port: Known("new")}
    )
    assert evaluate(expects(port, "old"), complete) is Truth.TRUE


def test_probe_never_sets_readiness_or_replaces_a_missing_read() -> None:
    slot = setting("enabled")
    ready = expects(slot, value=True)
    need = Need(TENANT, "edges")
    wait = Candidate(Operation("wait", OWNER), (ready,), (RequireRefresh(need, 10),))
    assert isinstance(advance(World({}), wait), Rejection)
    observed = World({slot: Known(value=True)})
    assert advance(observed, wait) == observed
    with pytest.raises(ValueError, match="wait"):
        _ = replace(wait, effects=(put(slot, value=True),))


def test_state_equality_preserves_boolean_type_and_pending_cleanup() -> None:
    slot = setting("enabled")
    state = World({slot: Known(value=True)})
    assert evaluate(expects(slot, 1), state) is Truth.FALSE
    assert (
        len(
            {
                state,
                World({slot: Known(1)}),
                replace(state, obligations=frozenset({expects(slot, value=False)})),
            }
        )
        == 3
    )
    with pytest.raises(ValueError, match="conflicting"):
        _ = Candidate(
            Operation(Step.PUBLISH, OWNER), (), (put(slot, 1), put(slot, value=True))
        )


def test_population_writes_retire_range_and_absence_certificates() -> None:
    need = Need(TENANT, "edges")
    users = Range(need.membership, "lan")
    free = Condition(setting("name"), Missing(), evidence_need=need)
    empty = Condition(users, Equals(frozenset()))
    state = World({users: Known(frozenset()), free.slot: Missing()})
    create = Candidate(
        Operation(Step.PROVISION, OWNER), (free,), (put(setting("name"), "new"),)
    )
    for effect in (
        Invalidate(need.membership),
        Set(need.membership, Known(frozenset({OWNER}))),
    ):
        changed = advance(
            state, Candidate(Operation(Step.PUBLISH, OWNER), (), (effect,))
        )
        assert isinstance(changed, World)
        assert evaluate(empty, changed) is Truth.UNKNOWN
        assert isinstance(advance(changed, create), Rejection)
    assert need.membership in create.reads


def test_refresh_only_reestablishes_the_checked_range() -> None:
    need = Need(TENANT, "edges")
    users = Range(need.membership, "lan")
    free = Condition(setting("name"), Missing(), evidence_need=need)
    empty = Condition(users, Equals(frozenset()), evidence_need=need)
    state = World({users: Known(frozenset()), free.slot: Missing()})
    changes = (Invalidate(need.membership), Set(users, Known(frozenset())))
    changed = advance(state, Candidate(Operation(Step.PUBLISH, OWNER), (), changes))
    assert isinstance(changed, World)
    assert evaluate(empty, changed) is Truth.TRUE
    assert evaluate(free, changed) is Truth.UNKNOWN
