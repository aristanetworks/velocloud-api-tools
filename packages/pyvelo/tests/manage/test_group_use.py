import asyncio
from collections import Counter
from typing import Final

import pytest
from fake_vco import CALL_CAP, FakeVco
from pyvelo.core.json import Json
from pyvelo.manage import group_use
from pyvelo.manage.bindings.group_use import StoredUse, stored_uses
from pyvelo.manage.group_use import GroupUse, group_uses
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.snapshot import own_rule_modules

GROUP: Final = "00000000-0000-4000-8000-000000000001"
OTHER: Final = "00000000-0000-4000-8000-000000000002"
GLOBAL: Final = "Global Segment"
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


async def test_reads_are_spaced_to_stay_under_the_vcos_limit(
    fake: FakeVco, monkeypatch: pytest.MonkeyPatch
) -> None:
    waited: list[float] = []
    sleep = asyncio.sleep

    async def pass_time(seconds: float) -> None:
        waited.append(seconds)
        await sleep(0)

    monkeypatch.setattr(group_use, "_pause", pass_time)
    monkeypatch.setattr(group_use, "_now", lambda: 0.0)
    groups = {GROUP: ResourceKey("AddressGroup", "g")}
    async with fake.client() as client:
        found = await group_uses(client, 1, groups)
    assert (found.uses, found.not_checked) == ((), ())
    methods = Counter(method for method, _ in fake.calls)
    reads = methods["edge/getEdgeConfigurationStack"]
    reads += methods["configuration/getConfiguration"]
    assert 0 < reads < CALL_CAP
    assert waited == pytest.approx([n * 5 / 30 for n in range(reads)])


def test_a_rule_without_a_name_is_found() -> None:
    nameless: Json = {"match": {"dAddressGroup": GROUP}}
    wire = edge(QOS={"data": segments(rules=[nameless])})
    (use,) = stored_uses(wire, {GROUP})
    assert use == StoredUse(GROUP, "QOS", GLOBAL, "")
    key = ResourceKey("AddressGroup", "g")
    told = GroupUse(key, ResourceKey("Edge", "e"), "QOS", use.segment, use.rule).text
    assert told == "edge e: its own business policy rule without a name"


@pytest.mark.parametrize("modules", [{"QOS": {"data": None}}, {"firewall": {}}])
def test_a_module_with_rules_that_holds_no_data_cannot_be_read(
    modules: dict[str, dict[str, Json]],
) -> None:
    own: Json = [{"name": name, **row} for name, row in modules.items()]
    with pytest.raises(ValueError, match="holds no data object"):
        _ = own_rule_modules([{"name": "own", "modules": own}, {"name": "profile"}])
