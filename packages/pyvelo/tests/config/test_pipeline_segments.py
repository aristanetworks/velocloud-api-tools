from typing import Any, Final

import httpx2
import pytest
from engine_save_support import (
    EDGE_FW_ID,
    EDGE_ID,
    GLOBAL_NAME,
    MODULE_IDS,
    serve_segments,
    world,
)
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.config import ConfigPipeline
from pyvelo.engine.contracts import ModuleStep
from pyvelo.engine.segments import template_entry
from pyvelo.testing import MockVcoClient
from refs_helpers import CONFIG, DS_ID
from segment_helpers import GLOBAL, GUEST, descriptor, ds_entry

UPDATE: Final = "configuration/updateConfigurationModule"
GUEST_NAME: Final = GUEST[1]
DENY_X: Final[Any] = {
    "outbound": {"x": {"_op": "add", "action": {"allow_or_deny": "deny"}, "match": {}}}
}


def profile_without_guest() -> MockVcoClient:
    client = world(ds_entries=[ds_entry(GLOBAL)])
    for module in ("firewall", "QOS"):
        row = client.store.rows[MODULE_IDS["profile", module]]
        row["data"]["segments"] = [
            s for s in row["data"]["segments"] if s["segment"]["name"] != GUEST_NAME
        ]
    serve_segments(client)
    return client


def entry(data: Any, name: str) -> Any:
    (found,) = [s for s in data["segments"] if s["segment"]["name"] == name]
    return found


def updated(client: MockVcoClient) -> list[tuple[int, Any]]:
    return [(p["id"], p["_update"]) for m, p in client.store.requests if m == UPDATE]


async def test_a_segment_stated_in_device_settings_is_added_to_the_profiles_three_modules() -> (  # noqa: E501 (a long test name)
    None
):
    client = profile_without_guest()
    pipeline = ConfigPipeline(client)
    added: Any = {"segments": {GUEST_NAME: {"_op": "add"}}}
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), added, at="deviceSettings"
    )
    ((first, *rest),) = (await pipeline.plan(state)).plan.rounds
    assert isinstance(first, ModuleStep)
    assert first.module == "deviceSettings"
    assert {s.module for s in rest if isinstance(s, ModuleStep)} == {"QOS", "firewall"}
    client.store.requests.clear()
    result = await pipeline.save(state)
    assert result.ok
    assert (result.lost, result.server_changes) == ({}, {})
    sent = updated(client)
    assert [i for i, _ in sent] == [
        DS_ID,
        MODULE_IDS["profile", "QOS"],
        MODULE_IDS["profile", "firewall"],
    ]
    (ds_rows,) = [u["refs"] for i, u in sent if i == DS_ID]
    rows = ds_rows["deviceSettings:segment"]
    assert GUEST[3] in [r["enterpriseObjectId"] for r in rows]
    for module_id, module in (
        (MODULE_IDS["profile", "QOS"], "QOS"),
        (MODULE_IDS["profile", "firewall"], "firewall"),
    ):
        (data,) = [u["data"] for i, u in sent if i == module_id]
        assert [s["segment"]["name"] for s in data["segments"]] == [
            GLOBAL_NAME,
            GUEST_NAME,
        ]
        assert entry(data, GUEST_NAME) == template_entry(module, descriptor(GUEST))
    stated: Any = {"segments": {GUEST_NAME: {}}}
    fresh = await pipeline.apply(
        await pipeline.load_profile(CONFIG), stated, at="deviceSettings"
    )
    assert (await pipeline.plan(fresh)).plan.rounds == ()


async def test_an_edge_entry_takes_its_segment_from_the_profile_and_lacks_none() -> (
    None
):
    client = world(edge_firewall=[{"segment": descriptor(GLOBAL), "outbound": []}])
    serve_segments(client)
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(
        await pipeline.load(EDGE_ID), {"segments": {GUEST_NAME: DENY_X}}, at="firewall"
    )
    client.store.requests.clear()
    result = await pipeline.save(state)
    assert result.ok
    ((module_id, update),) = updated(client)
    assert module_id == EDGE_FW_ID
    segments = update["data"]["segments"]
    assert [s["segment"] for s in segments] == [descriptor(GLOBAL), descriptor(GUEST)]
    assert entry(update["data"], GLOBAL_NAME)["outbound"] == []
    rules = entry(update["data"], GUEST_NAME)["outbound"]
    assert [r["action"]["allow_or_deny"] for r in rules] == ["deny"]


async def test_an_edge_entry_the_profile_lacks_is_written_with_the_profiles_others() -> (  # noqa: E501 (a long test name)
    None
):
    client = world(edge_firewall=[{"segment": descriptor(GUEST), "outbound": []}])
    serve_segments(client)
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(
        await pipeline.load(EDGE_ID),
        {"segments": {GUEST_NAME: DENY_X}},
        at="firewall",
    )
    client.store.requests.clear()
    assert (await pipeline.save(state)).ok
    ((_, update),) = updated(client)
    assert [s["segment"]["name"] for s in update["data"]["segments"]] == [
        GUEST_NAME,
        GLOBAL_NAME,
    ]
    assert entry(update["data"], GLOBAL_NAME)["outbound"] == []


@pytest.mark.parametrize(
    ("method", "error"),
    [
        (
            "get_enterprise_network_segments",
            VcoOperationError(
                "enterprise/getEnterpriseNetworkSegments", "insufficient privileges"
            ),
        ),
        (
            "get_enterprise_service_summaries",
            VcoOperationError(
                "enterprise/getEnterpriseServices", "insufficient privileges"
            ),
        ),
        ("get_enterprise_network_segments", httpx2.ReadTimeout("timed out")),
    ],
)
async def test_a_name_list_the_vco_refuses_to_read_raises_its_error(
    monkeypatch: pytest.MonkeyPatch, method: str, error: Exception
) -> None:
    client = profile_without_guest()

    async def refused(*_args: Any, **_kwargs: Any) -> Any:
        raise error

    monkeypatch.setattr(client, method, refused)
    with pytest.raises(type(error)):
        await ConfigPipeline(client).load_profile(CONFIG)


async def test_the_union_note_is_in_the_plan() -> None:
    client = profile_without_guest()
    pipeline = ConfigPipeline(client)
    added: Any = {"segments": {GUEST_NAME: {"_op": "add"}}}
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), added, at="deviceSettings"
    )
    client.store.requests.clear()

    planned = await pipeline.plan(state)

    notes = [
        (f.severity, f.data["segment"], f.data["modules"])
        for f in planned.plan.findings
        if f.rule == "shared_segment_added"
    ]
    assert notes == [("note", GUEST_NAME, ["QOS", "firewall"])]
    assert updated(client) == []
