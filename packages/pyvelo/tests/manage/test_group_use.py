from collections.abc import Callable
from typing import Final

import pytest
from execute_helpers import (
    configuration_named,
    edge_configuration_named,
    edge_named,
    provision_spoke,
)
from fake_vco import EDGES, PROFILES, FakeVco, held
from fake_vco_seed import Row
from pyvelo.core.json import Json
from pyvelo.manage.bindings.group_use import StoredUse, stored_uses
from pyvelo.manage.group_use import FoundUses, GroupUse, group_uses
from pyvelo.manage.model import ResourceKey, kind_noun

GROUP: Final = "00000000-0000-4000-8000-000000000001"
OTHER: Final = "00000000-0000-4000-8000-000000000002"
GLOBAL: Final = "Global Segment"
PROFILE: Final = "ut1-spoke"
EDGE: Final = "ut1-spoke-1"
GROUP_KEY: Final = ResourceKey("AddressGroup", "g")
PROFILE_KEY: Final = ResourceKey("Profile", PROFILE)
EDGE_KEY: Final = ResourceKey("Edge", EDGE)
KEYS: Final = ("sAddressGroup", "dAddressGroup", "sPortGroup", "dPortGroup")


def rule(name: str, key: str, group: str = GROUP) -> dict[str, Json]:
    return {"name": name, "match": {key: group, "proto": "no such protocol"}}


def edge(**modules: dict[str, Json]) -> dict[str, dict[str, Json]]:
    return modules


def segments(**lists: list[Json]) -> Json:
    entry: dict[str, Json] = {"segment": {"name": GLOBAL}, **lists}
    empty: dict[str, Json] = {"segment": {"name": "Voice"}}
    return {"segments": [empty, entry]}


@pytest.mark.parametrize("key", KEYS)
def test_each_way_a_rule_names_a_group_is_found(key: str) -> None:
    wire = edge(
        firewall={
            "data": segments(outbound=[rule("a", key)], inbound=[rule("b", key)])
        },
        QOS={"data": segments(rules=[rule("c", key)], defaults=[rule("d", key)])},
    )
    assert list(stored_uses(wire, {GROUP, OTHER})) == [
        StoredUse(GROUP, "firewall", GLOBAL, "a"),
        StoredUse(GROUP, "firewall", GLOBAL, "b"),
        StoredUse(GROUP, "QOS", GLOBAL, "c"),
        StoredUse(GROUP, "QOS", GLOBAL, "d"),
    ]


def test_a_rule_outside_every_segment_is_found_and_a_missing_group_is_not() -> None:
    both: Json = {
        "name": "x",
        "match": {"sAddressGroup": GROUP, "dAddressGroup": GROUP},
    }
    wire = edge(firewall={"data": {"inbound": [both], "segments": [{"outbound": 5}]}})
    assert list(stored_uses(wire, {GROUP})) == [StoredUse(GROUP, "firewall", None, "x")]
    assert list(stored_uses(wire, {OTHER})) == []


def test_a_group_that_only_the_modules_references_name_counts_as_used() -> None:
    ref: Json = {"objectGroup:portGroup": {"logicalId": GROUP}}
    held: Json = {"objectGroup:addressGroup": [{"logicalId": OTHER}]}
    data = segments(rules=[rule("a", "dAddressGroup", OTHER)])
    wire = edge(firewall={"refs": ref}, QOS={"data": data, "refs": held})
    assert list(stored_uses(wire, {GROUP, OTHER})) == [
        StoredUse(GROUP, "firewall", None, None),
        StoredUse(OTHER, "QOS", GLOBAL, "a"),
    ]


async def found_in(fake: FakeVco) -> FoundUses:
    async with fake.client() as client:
        return await group_uses(client, 1, {GROUP: GROUP_KEY})


async def test_the_lookup_reads_each_list_once_however_many_edges(
    fake: FakeVco,
) -> None:
    assert await found_in(fake) == FoundUses((), ())
    assert [method for method, _ in fake.calls] == [PROFILES, EDGES]
    for number in range(150):
        _ = provision_spoke(fake, f"more-{number}")
    fake.calls.clear()
    assert await found_in(fake) == FoundUses((), ())
    assert [method for method, _ in fake.calls] == [PROFILES, EDGES, EDGES]


@pytest.mark.parametrize("state", ["NEVER_ACTIVATED", "CONNECTED"])
async def test_an_edge_s_own_rule_is_found_whatever_the_edge_s_state(
    fake: FakeVco, state: str
) -> None:
    fake.store.edges[edge_named(fake, EDGE)]["edgeState"] = state
    held(fake, edge_configuration_named(fake, EDGE), "firewall")["data"] = segments(
        outbound=[rule("a", "sAddressGroup")]
    )
    assert (await found_in(fake)).uses == (
        GroupUse(GROUP_KEY, EDGE_KEY, "firewall", GLOBAL, "a"),
    )


@pytest.mark.parametrize(
    "listed",
    [{"logicalId": GROUP}, [{"logicalId": OTHER}, {"logicalId": GROUP}]],
    ids=["one reference", "an array"],
)
async def test_a_group_that_only_a_profile_s_references_name_is_found(
    fake: FakeVco, listed: Json
) -> None:
    held(fake, configuration_named(fake, PROFILE), "QOS")["refs"] = {
        "objectGroup:portGroup": listed
    }
    assert (await found_in(fake)).uses == (
        GroupUse(GROUP_KEY, PROFILE_KEY, "QOS", None, None),
    )


def without_configuration(row: Row) -> None:
    del row["configuration"]


def without_modules(row: Row) -> None:
    del row["configuration"]["enterprise"]["modules"]


def without_firewall(row: Row) -> None:
    listed = row["configuration"]["enterprise"]
    listed["modules"] = [m for m in listed["modules"] if m["name"] != "firewall"]


def without_own_data(row: Row) -> None:
    for module in row["configuration"]["enterprise"]["modules"]:
        module.pop("edgeSpecificData", None)


def without_own_flag(row: Row) -> None:
    for module in row["configuration"]["enterprise"]["modules"]:
        module.pop("edgeSpecificData", None)
        del module["isEdgeSpecific"]


def with_null_own_flag(row: Row) -> None:
    for module in row["configuration"]["enterprise"]["modules"]:
        module.pop("edgeSpecificData", None)
        module["isEdgeSpecific"] = None


def without_profile_modules(row: Row) -> None:
    del row["modules"]


def without_profile_firewall(row: Row) -> None:
    row["modules"] = [m for m in row["modules"] if m["name"] != "firewall"]


def without_profile_data(row: Row) -> None:
    for module in row["modules"]:
        del module["data"]


def without_profile_refs(row: Row) -> None:
    for module in row["modules"]:
        del module["refs"]


@pytest.mark.parametrize(
    ("user", "method", "lose"),
    [
        (EDGE_KEY, EDGES, without_configuration),
        (EDGE_KEY, EDGES, without_modules),
        (EDGE_KEY, EDGES, without_firewall),
        (EDGE_KEY, EDGES, without_own_data),
        (EDGE_KEY, EDGES, without_own_flag),
        (EDGE_KEY, EDGES, with_null_own_flag),
        (PROFILE_KEY, PROFILES, without_profile_modules),
        (PROFILE_KEY, PROFILES, without_profile_firewall),
        (PROFILE_KEY, PROFILES, without_profile_data),
        (PROFILE_KEY, PROFILES, without_profile_refs),
    ],
)
async def test_what_the_answer_leaves_out_counts_as_not_checked(
    fake: FakeVco, user: ResourceKey, method: str, lose: Callable[[Row], None]
) -> None:
    fake.edit_in_next_answer(method, user.name, lose)
    found = await found_in(fake)
    assert found.uses == ()
    (missed,) = found.not_checked
    assert missed.user == user
    assert missed.reason.startswith(f"cannot read {kind_noun(user.kind)} '{user.name}'")


async def test_values_pyvelo_does_not_know_do_not_stop_the_lookup(
    fake: FakeVco,
) -> None:
    def newer(row: Row) -> None:
        row["haState"] = "A_NEWER_STATE"
        for module in row["configuration"]["enterprise"]["modules"]:
            module["type"] = "A_NEWER_TYPE"

    held(fake, edge_configuration_named(fake, EDGE), "firewall")["data"] = segments(
        outbound=[rule("a", "sAddressGroup")]
    )
    fake.edit_in_next_answer(EDGES, EDGE, newer)
    assert await found_in(fake) == FoundUses(
        (GroupUse(GROUP_KEY, EDGE_KEY, "firewall", GLOBAL, "a"),), ()
    )


async def test_an_edge_with_no_module_of_its_own_has_no_rules(fake: FakeVco) -> None:
    row = held(fake, edge_configuration_named(fake, EDGE), "firewall")
    del fake.store.rows[row["id"]]
    assert await found_in(fake) == FoundUses((), ())


def test_a_rule_without_a_name_is_found() -> None:
    nameless: Json = {"match": {"dAddressGroup": GROUP}}
    wire = edge(QOS={"data": segments(rules=[nameless])})
    (use,) = stored_uses(wire, {GROUP})
    assert use == StoredUse(GROUP, "QOS", GLOBAL, "")
    key = ResourceKey("AddressGroup", "g")
    told = GroupUse(key, ResourceKey("Edge", "e"), "QOS", use.segment, use.rule).text
    assert told == "edge e: its own business policy rule without a name"
