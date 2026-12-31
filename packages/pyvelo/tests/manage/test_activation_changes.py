from collections.abc import Callable
from functools import partial
from typing import Final, get_args

import pytest
from activation_helpers import EXPIRED, FUTURE, KEY, PAST, SECOND_KEY, activation, hold
from execute_helpers import sent_since
from fake_vco import CANCEL_REACTIVATION, EDGES, RENEW_KEY, REQUEST_REACTIVATION
from lab_vco import OTHER_LOGICAL_ID
from pyvelo.core.json import Json
from pyvelo.manage.activation import ActivationVerb
from pyvelo.manage.rights import Right
from saved_token_runs import ID, OWN, PARTNER, Runs
from schedule_helpers import edit
from state_helpers import contents
from token_command_helpers import Ran
from token_vco import LevelName, Token

CREATE_EDGE: Final = Right("CREATE", "EDGE")
NEW_KEY: Final = "KEY-1-700"
UNTIL: Final = "until 2099-01-28"
NEW_UNTIL: Final = "until 2099-02-27"
ACTIVATED: Final = activation("ACTIVATED")
WAITING: Final = activation("REACTIVATION_PENDING")
DEVICE_CAME: Final = {"activationState": "ACTIVATED"}
NOT_ACTIVATED: Final = "refused: Edge store-1: it was never activated"
NOT_RENEWED: Final = "refused: Edge store-1: it is not waiting for a device"
RENEWED: Final = f"key {NEW_KEY}  {NEW_UNTIL}"
RENEWAL: Final = (RENEW_KEY, {"id": 700, "enterpriseId": ID})
NOTHING_SENT: Final = "nothing was sent for any edge\n"
NOT_CANCELED: Final = "nothing sent: it was not waiting for a reactivation"
NOT_REQUESTED: Final = "nothing sent: it was waiting for a reactivation already"


def change(runs: Runs, verb: str, *names: str) -> Ran:
    words = [word for name in names for word in ("edge", name)]
    return runs.commands.manage(
        "activation", verb, str(runs.folder), "--state", str(runs.state), *words
    )


@pytest.fixture
def runs(runs: Runs) -> Runs:
    _ = runs.save("enterprise")
    return runs


@pytest.mark.parametrize(
    ("verb", "stored", "sent", "status", "out"),
    [
        pytest.param(
            "reactivate",
            ACTIVATED,
            (REQUEST_REACTIVATION, {"edgeId": 700, "enterpriseId": ID}),
            0,
            f"Edge store-1  reactivation pending  key {NEW_KEY}  {NEW_UNTIL}\n",
            id="reactivate activated",
        ),
        pytest.param(
            "reactivate",
            WAITING,
            None,
            0,
            f"Edge store-1  reactivation pending  key {KEY}  {UNTIL}"
            f"  {NOT_REQUESTED}\n",
            id="reactivate waiting",
        ),
        pytest.param(
            "reactivate",
            activation("REACTIVATION_PENDING", expires=PAST),
            None,
            0,
            f"Edge store-1  reactivation pending  {EXPIRED}  {NOT_REQUESTED}\n",
            id="reactivate waiting, expired",
        ),
        pytest.param(
            "reactivate",
            activation("PENDING"),
            None,
            3,
            f"{NOT_ACTIVATED}; activation show prints its key\n{NOTHING_SENT}",
            id="reactivate pending",
        ),
        pytest.param(
            "reactivate",
            activation("PENDING", expires=PAST),
            None,
            3,
            f"{NOT_ACTIVATED}, and its key has expired; activation renew makes a new"
            f" one\n{NOTHING_SENT}",
            id="reactivate pending, expired",
        ),
        pytest.param(
            "reactivate",
            activation("UNASSIGNED"),
            None,
            3,
            f"{NOT_ACTIVATED}\n{NOTHING_SENT}",
            id="reactivate unassigned",
        ),
        pytest.param(
            "reactivate",
            None,
            None,
            3,
            f"refused: Edge store-1: it is not in the VCO\n{NOTHING_SENT}",
            id="reactivate gone",
        ),
        pytest.param(
            "cancel",
            ACTIVATED,
            None,
            0,
            f"Edge store-1  activated  {NOT_CANCELED}\n",
            id="cancel activated",
        ),
        pytest.param(
            "cancel",
            WAITING,
            (CANCEL_REACTIVATION, {"id": 700, "enterpriseId": ID}),
            0,
            "Edge store-1  activated\n",
            id="cancel waiting",
        ),
        pytest.param(
            "cancel",
            activation("PENDING"),
            None,
            0,
            f"Edge store-1  pending  key {KEY}  {UNTIL}  {NOT_CANCELED}\n",
            id="cancel pending",
        ),
        pytest.param(
            "cancel",
            activation("UNASSIGNED"),
            None,
            0,
            f"Edge store-1  unassigned  {NOT_CANCELED}\n",
            id="cancel unassigned",
        ),
        pytest.param(
            "cancel",
            None,
            None,
            3,
            f"refused: Edge store-1: it is not in the VCO\n{NOTHING_SENT}",
            id="cancel gone",
        ),
        pytest.param(
            "renew",
            activation("PENDING"),
            RENEWAL,
            0,
            f"Edge store-1  pending  {RENEWED}\n",
            id="renew pending",
        ),
        pytest.param(
            "renew",
            activation("PENDING", expires=PAST),
            RENEWAL,
            0,
            f"Edge store-1  pending  {RENEWED}\n",
            id="renew pending, expired",
        ),
        pytest.param(
            "renew",
            activation("REACTIVATION_PENDING"),
            RENEWAL,
            0,
            f"Edge store-1  reactivation pending  {RENEWED}\n",
            id="renew reactivation pending",
        ),
        pytest.param(
            "renew",
            activation("REACTIVATION_PENDING", expires=PAST),
            RENEWAL,
            0,
            f"Edge store-1  reactivation pending  {RENEWED}\n",
            id="renew reactivation pending, expired",
        ),
        pytest.param(
            "renew",
            ACTIVATED,
            None,
            3,
            f"{NOT_RENEWED}; activation reactivate lets another device take its"
            f" place\n{NOTHING_SENT}",
            id="renew activated",
        ),
        pytest.param(
            "renew",
            activation("UNASSIGNED"),
            None,
            3,
            f"{NOT_RENEWED}\n{NOTHING_SENT}",
            id="renew unassigned",
        ),
        pytest.param(
            "renew",
            None,
            None,
            3,
            f"refused: Edge store-1: it is not in the VCO\n{NOTHING_SENT}",
            id="renew gone",
        ),
    ],
)
def test_what_each_verb_does_in_each_state(  # noqa: PLR0913 (a cell of the table)
    runs: Runs,
    *,
    verb: str,
    stored: dict[str, str] | None,
    sent: tuple[str, dict[str, Json]] | None,
    status: int,
    out: str,
) -> None:
    hold(runs, {"store-1": stored or ACTIVATED})
    if stored is None:
        del runs.fake.store.edges[700]
    before = contents(runs.state)
    assert change(runs, verb, "store-1") == (status, out, "")
    assert sent_since(runs.fake) == ([] if sent is None else [sent])
    assert runs.fake.count(EDGES) == (1 if sent is None else 2)
    assert contents(runs.state) == before


@pytest.mark.parametrize("verb", get_args(ActivationVerb.__value__))
def test_one_edge_that_is_refused_stops_all(runs: Runs, verb: str) -> None:
    hold(runs, {"store-1": ACTIVATED, "store-2": WAITING, "store-3": ACTIVATED})
    del runs.fake.store.edges[702]
    ran = change(runs, verb, "store-1", "store-2", "store-3")
    assert (ran.status, ran.err) == (3, "")
    gone = f"refused: Edge store-3: it is not in the VCO\n{NOTHING_SENT}"
    assert ran.out.endswith(gone)
    assert sent_since(runs.fake) == []


def test_one_edge_that_cannot_be_reactivated_stops_all(runs: Runs) -> None:
    hold(runs, {"store-1": ACTIVATED, "store-2": activation("PENDING")})
    ran = change(runs, "reactivate", "store-1", "store-2")
    assert ran.status == 3
    assert "Edge store-2: it was never activated" in ran.out
    assert NOTHING_SENT in ran.out
    assert sent_since(runs.fake) == []


def test_an_edge_that_waits_already_is_told_beside_one_that_is_sent(runs: Runs) -> None:
    hold(
        runs,
        {
            "store-1": ACTIVATED,
            "store-2": activation("REACTIVATION_PENDING", SECOND_KEY),
        },
    )
    assert change(runs, "reactivate", "store-2", "store-1") == (
        0,
        (
            f"Edge store-1  reactivation pending  key {NEW_KEY}  {NEW_UNTIL}\n"
            f"Edge store-2  reactivation pending  key {SECOND_KEY}  {UNTIL}"
            f"  {NOT_REQUESTED}\n"
        ),
        "",
    )


def test_a_lost_answer_still_ends_with_the_key(runs: Runs) -> None:
    hold(runs, {"store-1": ACTIVATED})
    runs.commands.vco.failing(REQUEST_REACTIVATION, "lost")
    ran = change(runs, "reactivate", "store-1")
    assert (ran.status, ran.err) == (0, "")
    assert runs.fake.store.edges[700]["activationKey"] == NEW_KEY
    assert f"key {NEW_KEY}" in ran.out
    assert len(sent_since(runs.fake)) == 1


def test_a_lost_answer_to_a_cancel_is_no_failure(runs: Runs) -> None:
    hold(runs, {"store-1": WAITING})
    runs.commands.vco.failing(CANCEL_REACTIVATION, "lost")
    assert change(runs, "cancel", "store-1") == (0, "Edge store-1  activated\n", "")


@pytest.mark.parametrize("lost", [False, True])
def test_a_device_that_comes_before_the_cancel_is_a_failure(
    runs: Runs, *, lost: bool
) -> None:
    hold(runs, {"store-1": WAITING})
    edge = runs.fake.store.edges[700]
    runs.fake.edit_before_next(CANCEL_REACTIVATION, partial(edge.update, DEVICE_CAME))
    if lost:
        runs.commands.vco.failing(CANCEL_REACTIVATION, "lost")
    assert change(runs, "cancel", "store-1") == (
        1,
        "Edge store-1  activated\n",
        (
            "Edge store-1: a device was activated with the key first, and the edge has"
            " that device now\n"
        ),
    )


def test_a_cancel_by_somebody_else_in_between_is_no_failure(runs: Runs) -> None:
    hold(runs, {"store-1": WAITING})
    edge = runs.fake.store.edges[700]
    theirs = activation("ACTIVATED", SECOND_KEY)
    runs.fake.edit_before_next(CANCEL_REACTIVATION, partial(edge.update, theirs))
    assert change(runs, "cancel", "store-1") == (0, "Edge store-1  activated\n", "")


def test_a_request_by_somebody_else_in_between_is_told_with_its_key(runs: Runs) -> None:
    hold(runs, {"store-1": ACTIVATED})
    theirs = activation("REACTIVATION_PENDING", SECOND_KEY)
    runs.fake.edit_before_next(
        REQUEST_REACTIVATION, partial(runs.fake.store.edges[700].update, theirs)
    )
    assert change(runs, "reactivate", "store-1") == (
        0,
        f"Edge store-1  reactivation pending  key {SECOND_KEY}  {UNTIL}\n",
        "",
    )


def test_a_failure_at_one_edge_leaves_the_others_done(runs: Runs) -> None:
    hold(runs, {"store-1": ACTIVATED, "store-2": ACTIVATED})
    runs.fake.fail_next(REQUEST_REACTIVATION)
    ran = change(runs, "reactivate", "store-1", "store-2")
    assert (ran.status, ran.out) == (
        5,
        (
            "Edge store-1  activated\n"
            f"Edge store-2  reactivation pending  key KEY-1-701  {NEW_UNTIL}\n"
        ),
    )
    assert ran.err.startswith("Edge store-1: ")
    assert "simulated failure" in ran.err
    assert "store-2" not in ran.err


def test_a_lost_answer_without_an_effect_names_the_reason(runs: Runs) -> None:
    hold(runs, {"store-1": ACTIVATED})
    runs.fake.leave_unchanged(REQUEST_REACTIVATION)
    runs.commands.vco.failing(REQUEST_REACTIVATION, "lost")
    assert change(runs, "reactivate", "store-1") == (
        1,
        "Edge store-1  activated\n",
        (
            f"Edge store-1: {runs.commands.host} closed the connection before it"
            " answered\n"
        ),
    )


def test_a_connection_that_fails_names_the_host_that_was_contacted(
    runs: Runs, in_variables: Callable[[LevelName], Token]
) -> None:
    hold(runs, {"store-1": ACTIVATED})
    host = runs.commands.host
    edit(runs.folder, "target.yaml", f"vco: {host}", "vco: another.example.net")
    _ = in_variables("enterprise")
    runs.fake.leave_unchanged(REQUEST_REACTIVATION)
    runs.commands.vco.failing(REQUEST_REACTIVATION, "lost")
    ran = change(runs, "reactivate", "store-1")
    assert (ran.status, ran.err) == (
        1,
        f"Edge store-1: {host} closed the connection before it answered\n",
    )


def test_a_request_without_a_usable_key_afterwards_is_a_failure(runs: Runs) -> None:
    hold(runs, {"store-1": ACTIVATED})
    edge = runs.fake.store.edges[700]
    runs.fake.after[REQUEST_REACTIVATION] = lambda _params, _made: edge.update(
        activationKeyExpires=PAST
    )
    assert change(runs, "reactivate", "store-1") == (
        1,
        f"Edge store-1  reactivation pending  {EXPIRED}\n",
        "Edge store-1: the VCO took the call, but the edge does not show it\n",
    )


def test_a_call_that_the_vco_took_without_an_effect_is_a_failure(runs: Runs) -> None:
    hold(runs, {"store-1": WAITING})
    runs.fake.leave_unchanged(CANCEL_REACTIVATION)
    assert change(runs, "cancel", "store-1") == (
        1,
        f"Edge store-1  reactivation pending  key {KEY}  {UNTIL}\n",
        "Edge store-1: the VCO took the call, but the edge does not show it\n",
    )


def test_a_cancel_that_the_vco_answers_without_a_change_tells_its_reason(
    runs: Runs,
) -> None:
    hold(runs, {"store-1": WAITING})
    runs.fake.leave_unchanged(CANCEL_REACTIVATION)
    runs.fake.answer_next(CANCEL_REACTIVATION, {"rows": 0})
    assert change(runs, "cancel", "store-1") == (
        1,
        f"Edge store-1  reactivation pending  key {KEY}  {UNTIL}\n",
        "Edge store-1: cancel edge reactivation failed: it changed nothing\n",
    )


def test_an_edge_that_is_gone_after_its_call_is_told(runs: Runs) -> None:
    hold(runs, {"store-1": ACTIVATED})
    edges = runs.fake.store.edges
    runs.fake.after[REQUEST_REACTIVATION] = lambda _params, _made: edges.clear()
    ran = change(runs, "reactivate", "store-1")
    assert ran == (5, "Edge store-1  not in the VCO\n", "")


def test_a_failed_second_read_names_the_edges_that_a_call_was_sent_for(
    runs: Runs,
) -> None:
    hold(
        runs,
        {"store-1": ACTIVATED, "store-2": WAITING, "store-3": ACTIVATED},
    )
    runs.fake.fail_next(EDGES, nth=2)
    runs.fake.fail_next(REQUEST_REACTIVATION, nth=2)
    ran = change(runs, "reactivate", "store-1", "store-2", "store-3")
    assert (ran.status, ran.out) == (1, "")
    first, failed, last = ran.err.splitlines()
    assert first.startswith("cannot read the edges' activation: ")
    assert failed.startswith("Edge store-3: ")
    assert last == (
        "activation reactivate was sent for Edge store-1, Edge store-3; run"
        " activation show for their state"
    )
    assert len(sent_since(runs.fake)) == 2


def test_the_state_of_another_enterprise_is_refused_before_any_change(
    runs: Runs,
) -> None:
    hold(runs, {"store-1": ACTIVATED})
    runs.fake.enterprise = OTHER_LOGICAL_ID
    ran = change(runs, "reactivate", "store-1")
    assert (ran.status, ran.err) == (3, "")
    assert ran.out.startswith("refused: ")
    assert "this state belongs to another enterprise" in ran.out
    assert sent_since(runs.fake) == []


def test_a_token_without_the_right_is_passed_over(runs: Runs) -> None:
    hold(runs, {"store-1": ACTIVATED})
    for token in runs.commands.vco.tokens.values():
        token.rights -= {CREATE_EDGE}
    msp = runs.save("msp")
    ran = change(runs, "reactivate", "store-1")
    assert (ran.status, ran.err) == (
        0,
        f"token: {PARTNER}, because\n  {OWN}: lacks {CREATE_EDGE}\n",
    )
    assert f"key {NEW_KEY}" in ran.out
    (request,) = (
        one for one in runs.commands.vco.arrived if one.method == REQUEST_REACTIVATION
    )
    assert (request.credential, request.params["enterpriseId"]) == (msp.value, ID)


def test_the_only_token_without_the_right_is_refused_by_the_vco(runs: Runs) -> None:
    hold(runs, {"store-1": ACTIVATED, "store-2": ACTIVATED})
    for token in runs.commands.vco.tokens.values():
        token.rights -= {CREATE_EDGE}
    ran = change(runs, "reactivate", "store-1", "store-2")
    assert ran.status == 1
    assert ran.out == "Edge store-1  activated\nEdge store-2  activated\n"
    assert ran.err.count(str(CREATE_EDGE)) == 2


@pytest.mark.parametrize("verb", get_args(ActivationVerb.__value__))
@pytest.mark.parametrize(
    ("words", "problem"),
    [
        (("--all",), "the following arguments are required: what"),
        (("edge", "store-1", "--all"), "unrecognized arguments: --all"),
        ((), "the following arguments are required: what"),
    ],
)
def test_the_verbs_refuse_all(
    runs: Runs, verb: str, words: tuple[str, ...], problem: str
) -> None:
    hold(runs, {"store-1": ACTIVATED})
    ran = runs.commands.manage(
        "activation", verb, str(runs.folder), "--state", str(runs.state), *words
    )
    assert (ran.status, ran.out) == (2, "")
    assert problem in ran.err
    assert runs.commands.vco.arrived == []


@pytest.mark.parametrize(
    ("verb", "stored", "failing"),
    [
        ("reactivate", ACTIVATED, None),
        ("reactivate", ACTIVATED, REQUEST_REACTIVATION),
        ("reactivate", ACTIVATED, EDGES),
        ("renew", WAITING, None),
        ("renew", WAITING, RENEW_KEY),
        ("renew", WAITING, EDGES),
    ],
)
def test_keys_reach_standard_output_only(
    runs: Runs,
    caplog: pytest.LogCaptureFixture,
    verb: str,
    stored: dict[str, str],
    failing: str | None,
) -> None:
    hold(runs, {"store-1": stored, "store-2": stored})
    if failing is not None:
        runs.fake.fail_next(failing, nth=2)
    ran = change(runs, verb, "store-1", "store-2")
    assert len(sent_since(runs.fake)) == 2
    keys = [KEY, NEW_KEY, "KEY-2-701"]
    kept = b"".join(content for content, _ in contents(runs.state).values()).decode()
    assert (NEW_KEY in ran.out) == (failing != EDGES)
    assert not [one for one in keys if one in ran.err + caplog.text + kept]


def test_an_answer_that_cannot_be_read_quotes_no_key(runs: Runs) -> None:
    hold(runs, {"store-1": ACTIVATED})
    runs.fake.leave_unchanged(REQUEST_REACTIVATION)
    key = f'"{NEW_KEY}"'.encode()
    runs.commands.rewritten[REQUEST_REACTIVATION] = (key, b"[" + key + b"]")
    ran = change(runs, "reactivate", "store-1")
    assert ran == (
        1,
        "Edge store-1  activated\n",
        "Edge store-1: an answer of the VCO cannot be read\n",
    )


def test_the_help_of_reactivate_says_to_run_drift(runs: Runs) -> None:
    ran = runs.commands.manage("activation", "reactivate", "--help")
    assert ran.status == 0
    assert "run drift" in " ".join(ran.out.split())


def test_the_help_of_renew_says_that_the_old_key_stops_working(runs: Runs) -> None:
    ran = runs.commands.manage("activation", "renew", "--help")
    assert ran.status == 0
    assert "given out before stops working" in " ".join(ran.out.split())


def test_renewing_a_lost_answer_ends_with_the_key_the_vco_holds(runs: Runs) -> None:
    hold(runs, {"store-1": activation("PENDING")})
    runs.commands.vco.failing(RENEW_KEY, "lost")
    ran = change(runs, "renew", "store-1")
    assert ran == (0, f"Edge store-1  pending  {RENEWED}\n", "")
    assert runs.fake.store.edges[700]["activationKey"] == NEW_KEY


@pytest.mark.parametrize(
    ("expires", "shown"), [(FUTURE, f"key {KEY}  {UNTIL}"), (PAST, EXPIRED)]
)
def test_a_renewal_that_leaves_the_key_as_it_was_is_a_failure(
    runs: Runs, expires: str, shown: str
) -> None:
    hold(runs, {"store-1": activation("PENDING", expires=expires)})
    runs.fake.leave_unchanged(RENEW_KEY)
    assert change(runs, "renew", "store-1") == (
        1,
        f"Edge store-1  pending  {shown}\n",
        "Edge store-1: the VCO took the call, but the edge does not show it\n",
    )


def test_an_activated_edge_keeps_its_key(runs: Runs) -> None:
    hold(runs, {"store-1": activation("PENDING"), "store-2": ACTIVATED})
    ran = change(runs, "renew", "store-1", "store-2")
    assert ran.status == 3
    assert sent_since(runs.fake) == []
    keys = [edge["activationKey"] for edge in runs.fake.store.edges.values()]
    assert keys == [KEY, KEY]


def test_a_cancel_after_a_renewal_brings_back_the_first_key(runs: Runs) -> None:
    hold(runs, {"store-1": ACTIVATED})
    edge = runs.fake.store.edges[700]
    held: list[object] = []
    for verb in ("reactivate", "renew", "cancel"):
        assert change(runs, verb, "store-1").status == 0
        held.append(edge["activationKey"])
    assert held == [NEW_KEY, "KEY-2-700", KEY]


def test_a_token_that_can_only_update_edges_can_renew(runs: Runs) -> None:
    hold(runs, {"store-1": activation("PENDING")})
    for token in runs.commands.vco.tokens.values():
        token.rights -= {CREATE_EDGE}
    _ = runs.save("msp")
    ran = change(runs, "renew", "store-1")
    assert ran == (0, f"Edge store-1  pending  {RENEWED}\n", "")


def test_a_token_that_cannot_update_edges_is_passed_over_for_a_renewal(
    runs: Runs,
) -> None:
    hold(runs, {"store-1": activation("PENDING")})
    update = Right("UPDATE", "EDGE")
    for token in runs.commands.vco.tokens.values():
        token.rights -= {update}
    _ = runs.save("msp")
    ran = change(runs, "renew", "store-1")
    assert (ran.status, ran.err) == (
        0,
        f"token: {PARTNER}, because\n  {OWN}: lacks {update}\n",
    )
