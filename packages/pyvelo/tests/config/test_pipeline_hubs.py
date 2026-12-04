from typing import Any, Final

import pytest
from engine_save_support import (
    BRANCH_EDGE,
    GLOBAL_NAME,
    hub_b_on_a_profile_without_global,
    hub_world,
    in_global,
    profile_with_a_used_hub,
)
from hub_helpers import HUB_A, HUB_B
from pyvelo.client.hub_reads import BACKHAUL_REF
from pyvelo.config import ConfigPipeline
from pyvelo.engine.contracts import CallStep, ModuleStep
from pyvelo.engine.findings import PlanRefused, refusals
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.testing import MockVcoClient
from refs_helpers import CONFIG, DS_ID, QOS_ID
from segment_helpers import GLOBAL, GUEST

UPDATE: Final = "configuration/updateConfigurationModule"
MODULES: Final = "configuration/getConfigurationModules"
ENABLE: Final = "edge/enableEdgeForEdgeHub"
DISABLE: Final = "edge/disableEdgeForEdgeHub"
HUB_SERVICE: Final = 600 + HUB_A.id
SENT: Final = {UPDATE, MODULES, ENABLE, DISABLE}
GUEST_WITH_HUB: Final[Any] = {
    "segments": {
        GUEST[1]: {
            "vpn": {
                "enabled": True,
                "hub_edges": {
                    "enabled": True,
                    "vpn_hubs": {
                        HUB_A.logical_id: {"name": HUB_A.name, "type": "edgeHub"}
                    },
                },
            }
        }
    }
}
GUEST_WITH_HUB_B: Final[Any] = {
    "segments": {
        GUEST[1]: {
            "vpn": {
                "enabled": True,
                "hub_edges": {
                    "enabled": True,
                    "vpn_hubs": {
                        HUB_B.logical_id: {
                            "_op": "add",
                            "name": HUB_B.name,
                            "type": "edgeHub",
                        }
                    },
                },
            }
        }
    }
}
HUB_A_GONE: Final[Any] = {
    "segments": {
        GLOBAL_NAME: {
            "vpn": {
                "hub_edges": {
                    "enabled": False,
                    "vpn_hubs": {HUB_A.logical_id: {"_op": "delete"}},
                }
            }
        }
    }
}


def sent(client: MockVcoClient) -> list[tuple[str, Any]]:
    return [
        (m, p.get("id") if m == UPDATE else None)
        for m, p in client.store.requests
        if m in SENT
    ]


def rule_path(name: str, *fields: str) -> Path:
    return Path(
        (
            FieldStep("segments"),
            ItemStep(GLOBAL_NAME),
            FieldStep("rules"),
            ItemStep(name),
            *(FieldStep(f) for f in fields),
        )
    )


def backhaul_rule(*hubs: str) -> dict[str, Any]:
    return {
        "_op": "add",
        "match": {"appid": 5},
        "network_service": {"backhaul": {"hubs": list(hubs)}},
    }


async def test_a_hub_added_to_a_new_segment_is_written_enabled_and_its_row_written() -> (  # noqa: E501 (a long test name)
    None
):
    client = await hub_world()
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), GUEST_WITH_HUB, at="deviceSettings"
    )
    client.store.requests.clear()
    result = await pipeline.save(state)
    assert result.ok
    assert (result.lost, result.server_changes) == ({}, {})
    methods = [m for m, _ in sent(client)]
    assert methods == [MODULES, UPDATE, MODULES, UPDATE, UPDATE, ENABLE, UPDATE]
    updated = [i for m, i in sent(client) if m == UPDATE]
    assert (updated[0], updated[-1]) == (DS_ID, DS_ID)
    (enable,) = [p for m, p in client.store.requests if m == ENABLE]
    assert (enable["id"], enable["configurationId"], enable["segmentObjectId"]) == (
        HUB_A.id,
        CONFIG,
        GUEST[3],
    )
    enabled = next(s.answer for s in result.sent if isinstance(s.step, CallStep))
    assert isinstance(enabled, dict)
    *_, (_, last) = [(m, p) for m, p in client.store.requests if m == UPDATE]
    (row,) = last["_update"]["refs"]["deviceSettings:vpn:edgeHub"]
    assert row["enterpriseObjectId"] == enabled["id"]
    assert row["segmentObjectId"] == GUEST[3]
    fresh = await pipeline.apply(
        await pipeline.load_profile(CONFIG), GUEST_WITH_HUB, at="deviceSettings"
    )
    assert (await pipeline.plan(fresh)).plan.rounds == ()


async def test_a_hub_added_sends_its_row_with_the_segment_logical_id_and_roles() -> (
    None
):
    client = await profile_with_a_used_hub()
    hub_b_on_a_profile_without_global(client)
    client.store.vpn_check = True
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), GUEST_WITH_HUB_B, at="deviceSettings"
    )
    client.store.requests.clear()
    result = await pipeline.save(state)
    assert result.ok
    assert [m for m, _ in sent(client) if m != MODULES] == [ENABLE, UPDATE]
    *_, (_, last) = [(m, p) for m, p in client.store.requests if m == UPDATE]
    rows = last["_update"]["refs"]["deviceSettings:vpn:edgeHub"]
    (row,) = [r for r in rows if r["segmentObjectId"] == GUEST[3]]
    assert row["segmentLogicalId"] == GUEST[2]
    assert row["data"] == {
        "logicalId": HUB_B.logical_id,
        "roles": {"edgeHub": True, "edgeToEdgeBridge": False, "backHaulEdge": False},
    }


async def test_a_hub_in_use_removed_is_refused_naming_its_edges_and_nothing_is_sent() -> (  # noqa: E501 (a long test name)
    None
):
    client = await profile_with_a_used_hub()
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), HUB_A_GONE, at="deviceSettings"
    )
    client.store.requests.clear()
    result = await pipeline.save(state)
    assert not result.ok
    (refused,) = refusals(result.findings)
    assert (refused.unit, refused.rule) == (
        Path((FieldStep("hub_roles"),)),
        "hub_in_use",
    )
    assert refused.data == {
        "hub": HUB_A.logical_id,
        "segment_id": GLOBAL[0],
        "edges": [BRANCH_EDGE],
    }
    assert [m for m, _ in sent(client) if m != MODULES] == []


async def test_a_hub_in_use_removed_with_a_warning_is_disabled_then_written() -> None:
    client = await profile_with_a_used_hub()
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), HUB_A_GONE, at="deviceSettings"
    )
    client.store.requests.clear()
    result = await pipeline.save(state, in_use="warn")
    assert result.ok
    assert [f.rule for f in result.findings] == ["hub_in_use"]
    assert [(m, i) for m, i in sent(client) if m != MODULES] == [
        (DISABLE, None),
        (UPDATE, DS_ID),
    ]
    (disable,) = [p for m, p in client.store.requests if m == DISABLE]
    assert (disable["id"], disable["segmentObjectId"]) == (HUB_A.id, GLOBAL[3])
    *_, (_, written) = [(m, p) for m, p in client.store.requests if m == UPDATE]
    (entry,) = [
        s
        for s in written["_update"]["data"]["segments"]
        if s["segment"]["name"] == GLOBAL_NAME
    ]
    assert entry["vpn"]["edgeToEdgeHub"]["vpnHubs"] == []


async def test_a_backhaul_hub_not_on_the_hub_list_is_refused_at_apply() -> None:
    client = await profile_with_a_used_hub()
    pipeline = ConfigPipeline(client)
    added = {HUB_B.logical_id: {"_op": "add", "name": HUB_B.name, "type": "edgeHub"}}
    document: Any = {"segments": {GLOBAL_NAME: {"vpn": {"backhaul_edges": added}}}}
    state = await pipeline.load_profile(CONFIG)
    client.store.requests.clear()
    with pytest.raises(PlanRefused) as caught:
        _ = await pipeline.apply(state, document, at="deviceSettings")
    (refused,) = caught.value.findings
    assert refused.rule == "hub_not_on_hub_list"
    assert refused.path == Path(
        (FieldStep("segments"), ItemStep(GLOBAL_NAME), FieldStep("vpn"))
    )
    assert refused.data == {
        "list": "backhaul",
        "type": "edgeHub",
        "hubs": [HUB_B.logical_id],
    }
    assert [m for m, _ in sent(client) if m != MODULES] == []


@pytest.mark.parametrize(
    ("hubs", "rule", "data"),
    [
        ((HUB_B.name,), "names", {"identity": "HubService", "name": HUB_B.name}),
        ((), "invalid", {}),
    ],
    ids=["a hub with no service", "no hub"],
)
async def test_a_qos_rule_that_backhauls_needs_a_hub_with_a_service(
    hubs: tuple[str, ...], rule: str, data: dict[str, Any]
) -> None:
    client = await profile_with_a_used_hub()
    pipeline = ConfigPipeline(client)
    document = in_global("rules", {"web2": backhaul_rule(*hubs)})
    with pytest.raises(PlanRefused) as caught:
        _ = await pipeline.apply(
            await pipeline.load_profile(CONFIG), document, at="QOS"
        )
    (refused,) = caught.value.findings
    assert (refused.rule, refused.data) == (rule, data)
    assert refused.path == rule_path("web2", "network_service")


async def test_a_qos_rule_backhauling_to_a_hub_writes_the_hubs_row_with_the_rule() -> (
    None
):
    client = await profile_with_a_used_hub(backhaul=True)
    pipeline = ConfigPipeline(client)
    document = in_global("rules", {"web2": backhaul_rule(HUB_A.name)})
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), document, at="QOS"
    )
    ((step,),) = (await pipeline.plan(state)).plan.rounds
    assert isinstance(step, ModuleStep)
    client.store.requests.clear()
    result = await pipeline.save(state)
    assert result.ok
    ((_, update),) = [(m, p) for m, p in client.store.requests if m == UPDATE]
    assert update["id"] == QOS_ID
    rows = update["_update"]["refs"][BACKHAUL_REF]
    assert [(r["enterpriseObjectId"], r["segmentObjectId"]) for r in rows] == [
        (HUB_SERVICE, GLOBAL[3])
    ]
    (added,) = [
        r
        for r in update["_update"]["data"]["segments"][0]["rules"]
        if r["name"] == "web2"
    ]
    route = added["action"]["edge2CloudRouteAction"]["routeCfg"]
    assert [h["edgeLogicalId"] for h in route["backhaulEdges"]] == [HUB_A.logical_id]
