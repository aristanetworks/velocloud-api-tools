import asyncio
import json
import re
from collections.abc import Mapping
from typing import Any, Final

import pytest
from pyvelo.client.enterprise_reads import plan_enterprise_save
from pyvelo.client.plan_send import (
    ConfigurationPlan,
    ModuleTarget,
    PlanChanged,
    SaveResult,
    plan_summary,
    save_plan_summary,
    send_plan,
    send_save,
)
from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json
from pyvelo.engine.places import Layer
from pyvelo.engine.records import Context
from pyvelo.testing import MockVcoClient, make_module_json
from segment_helpers import GLOBAL, descriptor

from .engine.test_names import LOOKUP

CONFIG: Final = 100
IDS: Final = {"deviceSettings": 11, "WAN": 13}
UPDATE: Final = "configuration/updateConfigurationModule"
UUID: Final = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)
FILTER_ID: Final = "11111111-2222-4333-8444-555555555555"
OTHER_FILTER_ID: Final = "66666666-7777-4888-8999-aaaaaaaaaaaa"
STORED_FILTER_ID: Final = "0bad0bad-0000-4000-8000-000000000001"
LINK: Final = "00000000-0000-0000-0000-000000000043"
SHOWN_BGP: Final = 'deviceSettings.segments[\\"Global Segment\\"].bgp'
RULES: Final[list[Json]] = [
    {"match": {"type": "PREFIX", "value": "10.0.0.0/8"}, "action": {"type": "PERMIT"}}
]


def target(layer: Layer) -> ModuleTarget:
    return (
        ModuleTarget(edge_id=7) if layer == "edge" else ModuleTarget(profile_id=CONFIG)
    )


def ds_stored(bgp: Any) -> Json:
    return {
        "segments": [{"segment": descriptor(GLOBAL), "bgp": {"enabled": True, **bgp}}],
        "lan": {"interfaces": [], "networks": []},
    }


def wan_stored(classes: list[Json]) -> Json:
    return {
        "links": [
            {
                "internalId": LINK,
                "addressingVersion": "IPv4",
                "type": "WIRED",
                "name": "w",
                "classesOfService": {"classId": "c", "classesOfService": classes},
            }
        ]
    }


def store(stored: Mapping[str, Json]) -> MockVcoClient:
    client = MockVcoClient()
    modules = [
        make_module_json(
            module,
            data,
            module_id=IDS[module],
            configuration_id=CONFIG,
            version="1",
            refs={},
        )
        for module, data in stored.items()
    ]
    client.store.add_configuration({"id": CONFIG, "name": "C", "modules": modules})
    return client


def units_of(client: MockVcoClient) -> dict[str, Unit]:
    return {
        row["name"]: Unit(row["name"], row["id"], row["version"], row["data"], {})
        for row in client.store.rows.values()
        if row["configurationId"] == CONFIG and row["name"] in IDS
    }


def plan(
    client: MockVcoClient, layer: Layer, documents: Mapping[str, Json]
) -> ConfigurationPlan:
    units = units_of(client)
    planned = plan_configuration(
        layer, CONFIG, units, documents, Facts(), Context(names=LOOKUP)
    )
    assert refusals(planned.findings) == ()
    return ConfigurationPlan(planned, units, CONFIG, target=target(layer))


def save(
    client: MockVcoClient,
    layer: Layer,
    planned: ConfigurationPlan,
    reviewed: ConfigurationPlan,
) -> SaveResult:
    return asyncio.run(send_plan(client, target(layer), planned, expect=reviewed))


def bgp_document(bgp: Any) -> dict[str, Json]:
    return {"deviceSettings": {"segments": {GLOBAL[1]: {"bgp": bgp}}}}


def new_filter(**more: Json) -> dict[str, Json]:
    return {"rules": RULES, **more}


def neighbor(*filters: str, **more: Json) -> dict[str, Json]:
    return {"neighborAS": "65000", "inboundFilter": {"ids": list(filters)}, **more}


def sent_bgp(client: MockVcoClient) -> dict[str, Any]:
    (params,) = [p for m, p in client.store.requests if m == UPDATE]
    return params["_update"]["data"]["segments"][0]["bgp"]


def text(planned: ConfigurationPlan, layer: Layer) -> str:
    return json.dumps(plan_summary(planned, layer), default=repr, sort_keys=True)


FILTER_AND_NEIGHBOR: Final = bgp_document(
    {
        "filters": {"to-hub": new_filter(id=FILTER_ID)},
        "neighbors": {"192.0.2.1": neighbor(FILTER_ID)},
    }
)
FILTER_ALONE: Final = bgp_document({"filters": {"to-hub": new_filter()}})
NEIGHBOR_ALONE: Final = bgp_document({"neighbors": {"192.0.2.1": neighbor()}})


@pytest.mark.parametrize(
    "documents", [FILTER_AND_NEIGHBOR, FILTER_ALONE, NEIGHBOR_ALONE]
)
def test_a_reviewed_plan_adding_bgp_items_saves_after_a_fresh_plan(
    documents: dict[str, Json],
) -> None:
    client = store({"deviceSettings": ds_stored({})})
    reviewed = plan(client, "profile", documents)
    fresh = plan(client, "profile", documents)

    result = save(client, "profile", fresh, reviewed)

    assert result.ok


def test_a_reviewed_plan_differing_only_in_new_filter_ids_saves() -> None:
    client = store({"deviceSettings": ds_stored({})})
    other = bgp_document(
        {
            "filters": {"to-hub": new_filter(id=OTHER_FILTER_ID)},
            "neighbors": {"192.0.2.1": neighbor(OTHER_FILTER_ID)},
        }
    )
    reviewed = plan(client, "profile", other)
    fresh = plan(client, "profile", FILTER_AND_NEIGHBOR)

    assert save(client, "profile", fresh, reviewed).ok


def test_a_reviewed_plan_adding_a_wan_class_saves_after_a_fresh_plan() -> None:
    stored: list[Json] = [{"name": "a", "bandwidthPct": 1, "dscpTags": []}]
    client = store({"WAN": wan_stored(stored)})
    added = {"name": "voice", "bandwidth_percent": 5, "dscp_tags": []}
    wanted: list[Any] = [{"name": "a", "bandwidth_percent": 1, "dscp_tags": []}, added]
    documents: dict[str, Json] = {
        "WAN": {
            "links": [
                {
                    "internal_id": LINK,
                    "addressing_version": "IPv4",
                    "type_": "WIRED",
                    "name": "w",
                    "classes_of_service": {
                        "class_id": "c",
                        "classes_of_service": wanted,
                    },
                }
            ]
        }
    }
    reviewed = plan(client, "edge", documents)
    fresh = plan(client, "edge", documents)

    assert save(client, "edge", fresh, reviewed).ok
    assert "<new: WAN.links[" in text(fresh, "edge")
    assert not UUID.search(text(fresh, "edge").replace(LINK, ""))


def test_a_new_items_field_changed_since_review_is_a_changed_plan() -> None:
    client = store({"deviceSettings": ds_stored({})})
    reviewed = plan(client, "profile", NEIGHBOR_ALONE)
    changed = bgp_document({"neighbors": {"192.0.2.1": neighbor(neighborAS="65001")}})
    fresh = plan(client, "profile", changed)

    with pytest.raises(PlanChanged) as caught:
        _ = save(client, "profile", fresh, reviewed)
    assert [f.data["unit"] for f in caught.value.findings] == ["deviceSettings"]
    assert UPDATE not in [m for m, _ in client.store.requests]


def test_a_reference_moved_to_another_new_item_is_a_changed_plan() -> None:
    client = store({"deviceSettings": ds_stored({})})
    filters = {
        "to-hub": new_filter(id=FILTER_ID),
        "from-hub": new_filter(id=OTHER_FILTER_ID),
    }
    reviewed = plan(
        client,
        "profile",
        bgp_document(
            {"filters": filters, "neighbors": {"192.0.2.1": neighbor(FILTER_ID)}}
        ),
    )
    moved = bgp_document(
        {"filters": filters, "neighbors": {"192.0.2.1": neighbor(OTHER_FILTER_ID)}}
    )
    fresh = plan(client, "profile", moved)

    with pytest.raises(PlanChanged) as caught:
        _ = save(client, "profile", fresh, reviewed)
    assert [f.data["unit"] for f in caught.value.findings] == ["deviceSettings"]


def test_plan_text_shows_tokens_and_is_the_same_each_time() -> None:
    client = store({"deviceSettings": ds_stored({})})
    one = text(plan(client, "profile", FILTER_AND_NEIGHBOR), "profile")
    two = text(plan(client, "profile", FILTER_AND_NEIGHBOR), "profile")

    assert one == two
    assert not UUID.search(one)
    filter_token = f"<new: {SHOWN_BGP}.filters[to-hub]>"
    assert one.count(filter_token) >= 2
    assert f'<new: {SHOWN_BGP}.neighbors[\\"192.0.2.1\\"]>' in one


def test_the_request_holds_real_ids_and_every_reference_the_same_one() -> None:
    client = store({"deviceSettings": ds_stored({})})
    documents = bgp_document(
        {
            "filters": {"to-hub": new_filter(id=FILTER_ID)},
            "neighbors": {
                "192.0.2.1": neighbor(FILTER_ID, defaultRouteFilterIds=[FILTER_ID])
            },
        }
    )
    reviewed = plan(client, "profile", documents)

    assert save(client, "profile", plan(client, "profile", documents), reviewed).ok

    bgp = sent_bgp(client)
    (made,) = bgp["filters"]
    (item,) = bgp["neighbors"]
    assert UUID.fullmatch(made["id"])
    assert UUID.fullmatch(item["id"])
    assert item["inboundFilter"]["ids"] == [made["id"]]
    assert item["defaultRouteFilterIds"] == [made["id"]]
    assert "<new" not in json.dumps(bgp)


def test_a_stored_id_is_shown_and_compared_as_itself() -> None:
    held = {"id": STORED_FILTER_ID, "name": "kept", "rules": RULES}
    client = store({"deviceSettings": ds_stored({"filters": [held]})})
    documents = bgp_document({"neighbors": {"192.0.2.1": neighbor(STORED_FILTER_ID)}})
    reviewed = plan(client, "profile", documents)
    fresh = plan(client, "profile", documents)

    shown = text(fresh, "profile")
    assert STORED_FILTER_ID in shown
    assert f"<new: {SHOWN_BGP}.filters[kept]>" not in shown
    assert save(client, "profile", fresh, reviewed).ok


def test_a_reviewed_enterprise_save_adding_bgp_items_saves_after_a_fresh_plan() -> None:
    client = store({"deviceSettings": ds_stored({})})
    configurations = {target("profile"): FILTER_AND_NEIGHBOR}

    async def run() -> SaveResult:
        reviewed = await plan_enterprise_save(
            client, None, configurations=configurations
        )
        fresh = await plan_enterprise_save(client, None, configurations=configurations)
        shown = json.dumps(save_plan_summary(fresh), default=repr)
        assert shown == json.dumps(save_plan_summary(reviewed), default=repr)
        assert not UUID.search(shown)
        return await send_save(client, fresh, expect=reviewed)

    assert asyncio.run(run()).ok
    (made,) = sent_bgp(client)["filters"]
    assert made["id"] == FILTER_ID
