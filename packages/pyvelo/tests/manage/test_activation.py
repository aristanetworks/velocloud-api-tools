import json
import shutil
import uuid
from typing import Any, Final

import pytest
from fake_vco import EDGES
from lab_replay import is_write
from lab_vco import LOGICAL_ID, OTHER_LOGICAL_ID
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.state_files import opened_store
from saved_token_runs import PARTNER, Runs
from schedule_helpers import HUB_AND_SPOKES, edit
from state_helpers import contents
from token_command_helpers import Ran

FUTURE: Final = "2099-01-28T10:00:00.000Z"
PAST: Final = "2020-12-01T10:00:00.000Z"
KEY: Final = "0000-0000-0000-0001"
SECOND_KEY: Final = "1111-1111-1111-0002"
STORE_1: Final = "edges/ut1-spoke-1.yaml"
NO_ID: Final = "the state has no ID for it; apply the files first"


def activation(state: str, key: str = KEY, expires: str = FUTURE) -> dict[str, str]:
    return {
        "activationState": state,
        "activationKey": key,
        "activationKeyExpires": expires,
        "edgeState": "NEVER_ACTIVATED" if state == "PENDING" else "CONNECTED",
    }


def record(runs: Runs, ids: dict[str, int], enterprise: uuid.UUID = LOGICAL_ID) -> None:
    with opened_store(runs.state, "lab") as store:
        store.assign_enterprise(enterprise)
        for name, id_ in ids.items():
            store.set_id(ResourceKey("Edge", name), id_)


def record_pending(runs: Runs, *names: str) -> None:
    with opened_store(runs.state, "lab") as store:
        store.assign_enterprise(LOGICAL_ID)
        for name in names:
            store.set_pending(ResourceKey("Edge", name))


def hold(runs: Runs, edges: dict[str, dict[str, str]]) -> None:
    ids = {name: 700 + number for number, name in enumerate(edges)}
    for name, id_ in ids.items():
        runs.fake.store.add_edge(id_, logical_id=str(uuid.UUID(int=id_)), name=name)
        runs.fake.store.edges[id_].update(edges[name])
    record(runs, ids)


def show(runs: Runs, *words: str) -> Ran:
    return runs.commands.manage(
        "activation", "show", str(runs.folder), "--state", str(runs.state), *words
    )


@pytest.fixture
def runs(runs: Runs) -> Runs:
    _ = runs.save("enterprise")
    return runs


@pytest.mark.parametrize(
    ("stored", "line"),
    [
        (activation("PENDING"), f"pending  key {KEY}  until 2099-01-28"),
        (activation("PENDING", expires=PAST), "pending  key expired on 2020-12-01"),
        (activation("ACTIVATED"), "activated"),
        (
            activation("REACTIVATION_PENDING"),
            f"reactivation pending  key {KEY}  until 2099-01-28",
        ),
        (activation("UNASSIGNED"), "unassigned"),
    ],
    ids=["pending", "expired", "activated", "reactivation pending", "unassigned"],
)
def test_each_state_is_told(runs: Runs, stored: dict[str, str], line: str) -> None:
    hold(runs, {"store-1": stored})
    assert show(runs, "edge", "store-1") == (0, f"Edge store-1  {line}\n", "")


@pytest.mark.parametrize("words", [("edge", "store-1"), ("--all",)])
def test_an_edge_that_was_never_activated_is_shown_when_named_and_with_all(
    runs: Runs, words: tuple[str, ...]
) -> None:
    hold(runs, {"store-1": activation("PENDING")})
    assert KEY in show(runs, *words).out


def test_only_the_edges_named_are_asked_for_and_shown(runs: Runs) -> None:
    hold(runs, {"store-1": activation("PENDING"), "store-2": activation("ACTIVATED")})
    assert show(runs, "edge", "store-2").out == "Edge store-2  activated\n"
    assert show(runs, "--all").out.count("Edge") == 2
    named, every = (params for method, params in runs.fake.calls if method == EDGES)
    assert named["edgeIds"] == [701]
    assert "edgeIds" not in every


def test_an_edge_that_is_gone_is_told(runs: Runs) -> None:
    hold(
        runs,
        {
            "store-1": activation("PENDING"),
            "store-10": activation("REACTIVATION_PENDING", SECOND_KEY),
            "store-2": activation("PENDING"),
        },
    )
    del runs.fake.store.edges[702]
    assert show(runs, "--all") == (
        5,
        (
            f"Edge store-1   pending               key {KEY}  until 2099-01-28\n"
            f"Edge store-10  reactivation pending  key {SECOND_KEY}  until 2099-01-28\n"
            "Edge store-2   not in the VCO\n"
        ),
        "",
    )


def test_json_holds_a_key_only_where_the_text_does(runs: Runs) -> None:
    hold(
        runs,
        {
            "a": activation("PENDING"),
            "b": activation("PENDING", SECOND_KEY, PAST),
            "c": activation("ACTIVATED", SECOND_KEY),
            "d": activation("UNASSIGNED", SECOND_KEY),
            "e": activation("PENDING", SECOND_KEY),
        },
    )
    del runs.fake.store.edges[704]
    ran = show(runs, "--all", "--json")
    rows: Any = json.loads(ran.out)
    assert (ran.status, ran.err) == (5, "")
    assert [tuple(row.values()) for row in rows] == [
        ("a", "PENDING", KEY, "2099-01-28T10:00:00+00:00"),
        ("b", "PENDING", None, "2020-12-01T10:00:00+00:00"),
        ("c", "ACTIVATED", None, None),
        ("d", "UNASSIGNED", None, None),
        ("e", None, None, None),
    ]
    assert {tuple(row) for row in rows} == {("edge", "state", "key", "expires")}


def test_more_edges_than_a_page_take_one_call_a_page(runs: Runs) -> None:
    hold(runs, {f"store-{n:03}": activation("PENDING") for n in range(450)})
    ran = show(runs, "--all")
    assert (ran.status, ran.out.count(KEY)) == (0, 450)
    assert runs.fake.count(EDGES) == 3


@pytest.mark.parametrize(
    ("words", "problem"),
    [
        (
            ("edge", "ut1-spoke-1", "model"),
            "Edge ut1-spoke-1 model: name the edge without a field",
        ),
        (
            ("profile", "ut1-spoke"),
            "Profile ut1-spoke: only an edge has an activation key",
        ),
        (("edge", "ut1-spoke-2"), f"Edge ut1-spoke-2: {NO_ID}"),
        (("edges/renamed.yaml",), f"Edge renamed: {NO_ID}"),
        ((), "name a resource, a field of one, or --all"),
    ],
    ids=["field", "profile", "no ID", "rename not applied", "no words"],
)
def test_what_cannot_be_shown_is_refused_before_any_contact(
    runs: Runs, words: tuple[str, ...], problem: str
) -> None:
    _ = shutil.copytree(HUB_AND_SPOKES / "edges", runs.folder / "edges")
    _ = shutil.copytree(HUB_AND_SPOKES / "profiles", runs.folder / "profiles")
    renamed = "name: renamed\nrenamed_from: ut1-spoke-1"
    edit(runs.folder, STORE_1, "name: ut1-spoke-1", renamed)
    _ = (runs.folder / STORE_1).rename(runs.folder / "edges/renamed.yaml")
    hold(runs, {"ut1-spoke-1": activation("PENDING")})
    assert show(runs, *words) == (3, f"refused: {problem}\n", "")
    assert runs.commands.vco.arrived == []


def test_a_state_without_edges_is_refused_with_all(runs: Runs) -> None:
    ran = show(runs, "--all")
    problem = "the state has no ID for any edge; apply the files first"
    assert ran == (3, f"refused: {problem}\n", "")
    assert runs.commands.vco.arrived == []


def test_all_names_each_edge_that_has_no_id_yet(runs: Runs) -> None:
    hold(runs, {"store-1": activation("ACTIVATED")})
    record_pending(runs, "store-3", "store-2")
    assert show(runs, "--all") == (
        5,
        "Edge store-1  activated\n",
        f"Edge store-2: {NO_ID}\nEdge store-3: {NO_ID}\n",
    )


@pytest.mark.parametrize("words", [("--all",), ("--all", "--json")])
def test_all_with_only_edges_that_have_no_id_yet_contacts_nobody(
    runs: Runs, words: tuple[str, ...]
) -> None:
    record_pending(runs, "store-1")
    assert show(runs, *words) == (5, "", f"Edge store-1: {NO_ID}\n")
    assert runs.commands.vco.arrived == []


def test_the_state_of_another_enterprise_is_refused(runs: Runs) -> None:
    hold(runs, {"store-1": activation("PENDING")})
    runs.fake.enterprise = OTHER_LOGICAL_ID
    ran = show(runs, "edge", "store-1")
    assert (ran.status, ran.out) == (1, "")
    assert "this state belongs to another enterprise" in ran.err
    assert runs.fake.count(EDGES) == 0


def test_show_sends_only_reads_and_leaves_the_state_alone(
    runs: Runs, caplog: pytest.LogCaptureFixture
) -> None:
    hold(runs, {"store-1": activation("PENDING")})
    before = contents(runs.state)
    ran = show(runs, "--all")
    assert (ran.status, ran.err) == (0, "")
    assert contents(runs.state) == before
    assert not any(is_write(method) for method, _ in runs.fake.calls)
    assert KEY in ran.out
    assert KEY not in caplog.text


def test_a_failed_read_quotes_no_key(runs: Runs) -> None:
    hold(runs, {"store-1": activation("PENDING"), "store-2": activation("PENDING")})
    runs.commands.secrets.append(KEY)
    key = f'"{KEY}"'.encode()
    runs.commands.rewritten[EDGES] = (key, b"[" + key + b"]")
    ran = show(runs, "--all")
    assert (ran.status, ran.out) == (1, "")
    assert ran.err.startswith("cannot read the edges' activation: ")
    assert KEY not in ran.err


def test_an_edge_without_an_activation_state_ends_the_command(runs: Runs) -> None:
    hold(runs, {"store-1": {}})
    problem = "cannot read edge 'store-1': it has no activation state\n"
    assert show(runs, "--all") == (1, "", problem)


def test_a_key_that_never_expires_has_no_date(runs: Runs) -> None:
    stored = activation("PENDING")
    del stored["activationKeyExpires"]
    hold(runs, {"store-1": stored})
    assert show(runs, "--all").out == f"Edge store-1  pending  key {KEY}\n"


def test_a_token_of_another_level_is_named_on_standard_error(runs: Runs) -> None:
    hold(runs, {"store-1": activation("ACTIVATED")})
    for token in runs.commands.vco.tokens.values():
        token.rights = frozenset()
    _ = runs.save("msp")
    ran = show(runs, "--all")
    assert (ran.status, ran.out) == (0, "Edge store-1  activated\n")
    assert ran.err.startswith(f"token: {PARTNER}, because\n")
