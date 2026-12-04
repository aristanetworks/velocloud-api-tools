import uuid
from typing import Any, Final

from hub_helpers import HUB_A, HUB_B, Hub, ds_with_vpn
from pyvelo.client.enterprise_reads import (
    SavePlan,
    object_usage,
    plan_enterprise_save,
    read_objects,
)
from pyvelo.client.plan_send import ModuleTarget
from pyvelo.client.schemas import NetworkSegment
from pyvelo.client.schemas.edge import CreateEdge, Site
from pyvelo.client.schemas.enterprise import (
    GetEnterpriseService,
    InsertEnterpriseService,
)
from pyvelo.client.schemas.profiles import CreateProfile
from pyvelo.core.enums import ModelNumber
from pyvelo.engine.contracts import CallStep, ModuleStep, ObjectStep, placeholder
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json
from pyvelo.testing import MockVcoClient, make_module_json, network_segment_wire
from refs_helpers import dns, segment_row
from segment_helpers import GLOBAL, GUEST, firewall_entry, qos_entry

P1: Final = 100
P2: Final = 200
PRIMARY: Final = "deviceSettings:dns:primaryProvider"
SERVERS: Final = {"isPrivate": False, "ipv4Servers": ["10.0.0.1"]}


def _segment_rows(config: int, entries: list[dict[str, Any]]) -> dict[str, Any]:
    rows = []
    for entry in entries:
        held = entry["segment"]
        number = held["segmentId"]
        object_id = GLOBAL[3] if number == GLOBAL[0] else GUEST[3]
        row = segment_row(number, object_id, held["segmentLogicalId"])
        row.update(
            configurationId=config, moduleId=config + 10, id=config * 100 + number
        )
        rows.append(row)
    return {"deviceSettings:segment": rows[0] if len(rows) == 1 else rows}


def _profile(config: int, name: str, ds: list[dict[str, Any]]) -> dict[str, Any]:
    data = {"lan": {"networks": [], "interfaces": []}, "segments": ds}
    return {
        "id": config,
        "name": name,
        "logicalId": str(uuid.UUID(int=config)),
        "modules": [
            make_module_json(
                "deviceSettings",
                data,
                module_id=config + 10,
                configuration_id=config,
                refs=_segment_rows(config, ds),
            ),
            make_module_json(
                "QOS",
                {"segments": [qos_entry(GLOBAL)]},
                module_id=config + 11,
                configuration_id=config,
            ),
            make_module_json(
                "firewall",
                {"segments": [firewall_entry(GLOBAL)]},
                module_id=config + 12,
                configuration_id=config,
            ),
        ],
    }


def _served_segments(client: MockVcoClient) -> None:
    served = [
        NetworkSegment.model_validate(
            network_segment_wire(
                name, number, object_id=object_id, logical_id=uuid.UUID(logical)
            )
        )
        for number, name, logical, object_id in (GLOBAL, GUEST)
    ]
    for number, name, logical, object_id in (GLOBAL, GUEST):
        client.store.add_object(
            object_id,
            logical_id=logical,
            name=name,
            type_="REGULAR",
            object_="NETWORK_SEGMENT",
            data={"segmentId": number},
        )

    async def segments(_: object) -> list[NetworkSegment]:
        return served

    client.get_enterprise_network_segments = segments  # pyright: ignore[reportAttributeAccessIssue] (the typed listing answers both segments)


def _client(*profiles: tuple[int, str]) -> MockVcoClient:
    client = MockVcoClient()
    del client.store.objects[1]
    _served_segments(client)
    for config, name in profiles:
        entry = ds_with_vpn(GLOBAL)
        entry["dns"] = dns()
        client.store.add_configuration(_profile(config, name, [entry]))
    return client


def _flat(planned: SavePlan) -> list[Any]:
    return [step for each in planned.plan.rounds for step in each]


async def _dns(client: MockVcoClient, name: str) -> int:
    answer = await client.insert_enterprise_service(
        InsertEnterpriseService(type_="dns", name=name, data=dict(SERVERS))
    )
    return answer.id_


def _provider(name: str) -> dict[str, Json]:
    provider: Json = {"dns": {"primary_provider": {"service": name}}}
    return {"deviceSettings": {"segments": {GLOBAL[1]: provider}}}


async def test_read_objects_lists_each_kind_once_as_the_vco_answers_it() -> None:
    client = _client()
    object_id = await _dns(client, "Corp")
    client.store.requests.clear()
    rows = await read_objects(client, None, ["services.dns", "segments"])
    assert [m for m, _ in client.store.requests] == [
        "enterprise/getEnterpriseServices",
        "enterprise/getEnterpriseNetworkSegments",
    ]
    (dns,) = rows["services.dns"]
    assert dns == await client.get_enterprise_service(
        GetEnterpriseService(id_=object_id)
    )
    assert {str(r["name"]) for r in rows["segments"] if isinstance(r, dict)} >= {
        GLOBAL[1],
        GUEST[1],
    }


async def test_object_usage_answers_the_configuration_rows_and_nothing_for_groups() -> (
    None
):
    client = _client((P1, "P1"))
    object_id = await _dns(client, "Corp")
    planned = await plan_enterprise_save(
        client, None, configurations={ModuleTarget(profile_id=P1): _provider("Corp")}
    )
    assert refusals(planned.plan.findings) == ()
    (write,) = [s for s in _flat(planned) if isinstance(s, ModuleStep)]
    client.store.rows[P1 + 10]["refs"] = write.refs
    (used,) = await object_usage(client, None, "services.dns", object_id)
    assert isinstance(used, dict)
    assert (used["id"], used["moduleId"]) == (P1, P1 + 10)
    assert await object_usage(client, None, "object_groups.address", object_id) == ()


async def test_a_dns_service_created_and_named_by_a_profile_plans_two_rounds() -> None:
    client = _client((P1, "P1"))
    objects: Any = {"services": {"dns": {"Branch DNS": dict(SERVERS)}}}
    planned = await plan_enterprise_save(
        client,
        None,
        objects=objects,
        configurations={ModuleTarget(profile_id=P1): _provider("Branch DNS")},
    )
    assert refusals(planned.plan.findings) == ()
    ((insert,), (write,)) = planned.plan.rounds
    assert isinstance(insert, ObjectStep)
    assert (insert.kind, insert.op) == ("services.dns", "insert")
    assert isinstance(write, ModuleStep)
    assert (write.module, write.configuration_id) == ("deviceSettings", P1)
    refs: Any = write.refs
    (row,) = refs[PRIMARY]
    assert row["enterpriseObjectId"] == placeholder("answer", 0, "id")
    assert [p.configuration_id for p in planned.parts] == [P1]
    assert list(planned.minted.named.values()) == [("services.dns", "Branch DNS")]


def _guest_with_hub(hub: Hub) -> dict[str, Any]:
    hubs = {hub.logical_id: {"_op": "add", "name": hub.name, "type": "edgeHub"}}
    vpn = {"enabled": True, "hub_edges": {"enabled": True, "vpn_hubs": hubs}}
    return {"deviceSettings": {"segments": {GUEST[1]: {"_op": "add", "vpn": vpn}}}}


async def test_two_profiles_each_using_the_others_edge_as_hub_plan_three_rounds() -> (
    None
):
    client = _client((P1, "P1"), (P2, "P2"))
    for hub, profile, edge_config in ((HUB_A, P1, 70), (HUB_B, P2, 80)):
        client.store.add_edge(hub.id, logical_id=hub.logical_id, name=hub.name)
        client.store.add_configuration(
            {"id": edge_config, "name": "Edge Specific Profile", "modules": []}
        )
        client.store.add_stack(edge_config, profile, edge_id=hub.id)
    planned = await plan_enterprise_save(
        client,
        None,
        configurations={
            ModuleTarget(profile_id=P1): _guest_with_hub(HUB_B),
            ModuleTarget(profile_id=P2): _guest_with_hub(HUB_A),
        },
    )
    assert refusals(planned.plan.findings) == ()
    first, second, third = planned.plan.rounds
    written = {
        (s.module, s.configuration_id) for s in first if isinstance(s, ModuleStep)
    }
    assert written == {
        (m, p) for m in ("deviceSettings", "QOS", "firewall") for p in (P1, P2)
    }
    assert all(isinstance(s, CallStep) and s.enable for s in second)
    again = [s for s in third if isinstance(s, ModuleStep)]
    assert [(s.module, s.configuration_id) for s in again] == [
        ("deviceSettings", P1),
        ("deviceSettings", P2),
    ]


async def test_two_dns_services_that_swap_names_plan_three_writes() -> None:
    client = _client()
    a = await _dns(client, "A")
    b = await _dns(client, "B")
    rows = {o["id"]: o["logicalId"] for o in client.store.objects.values()}
    objects: Any = {
        "services": {"dns": {"A": {"logicalId": rows[b]}, "B": {"logicalId": rows[a]}}}
    }
    planned = await plan_enterprise_save(client, None, objects=objects)
    assert refusals(planned.plan.findings) == ()
    writes = [
        (s.op, s.id, s.row["name"] if isinstance(s.row, dict) else None)
        for s in _flat(planned)
    ]
    assert writes == [
        ("update", a, f"A ~{rows[a][:8]}"),
        ("update", b, "A"),
        ("update", a, "B"),
    ]
    assert [len(each) for each in planned.plan.rounds] == [1, 1, 1]


async def test_a_delete_of_a_group_notes_that_its_usage_is_not_read() -> None:
    client = _client()
    client.store.object_store.handlers()["enterprise/insertObjectGroup"](
        {
            "name": "Servers",
            "type": "address_group",
            "data": [{"ip": "10.0.0.0", "mask": "255.0.0.0", "rule_type": "netmask"}],
        }
    )
    objects: Any = {"object_groups": {"address": {"Servers": {"_op": "delete"}}}}
    planned = await plan_enterprise_save(client, None, objects=objects)
    assert refusals(planned.plan.findings) == ()
    notes = [f for f in planned.plan.findings if f.rule == "usage_not_read"]
    assert [n.data for n in notes] == [{"kind": "object_groups.address"}]
    (step,) = _flat(planned)
    assert (step.kind, step.op) == ("object_groups.address", "delete")


async def test_objects_stated_as_the_store_holds_them_plan_nothing() -> None:
    client = _client()
    _ = await _dns(client, "Corp")
    client.store.object_store.handlers()["enterprise/insertObjectGroup"](
        {
            "name": "Servers",
            "type": "address_group",
            "data": [{"ip": "10.0.0.0", "mask": "255.0.0.0", "rule_type": "netmask"}],
        }
    )
    objects: Any = {
        "services": {"dns": {"Corp": dict(SERVERS)}},
        "object_groups": {
            "address": {
                "Servers": {
                    "data": [
                        {"ip": "10.0.0.0", "mask": "255.0.0.0", "rule_type": "netmask"}
                    ]
                }
            }
        },
    }
    planned = await plan_enterprise_save(client, None, objects=objects)
    assert refusals(planned.plan.findings) == ()
    assert planned.plan.rounds == ()


async def test_creates_stated_as_the_vco_made_them_plan_nothing() -> None:
    client = _client((P1, "P1"))
    client.store.object_store.template = P1
    client.store.object_store.licenses = [
        {"id": 9, "licenseId": 90, "sku": "SKU-1", "name": "Standard"}
    ]
    profile = await client.create_enterprise_profile(
        CreateProfile(name="Branch", description="new branch")
    )
    _ = await client.create_edge(
        CreateEdge(
            configuration_id=profile.id_,
            name="Store-9",
            model_number=ModelNumber.EDGE6_X0,
            edge_license_id=9,
            description="till",
            site=Site(name="Store 9", city="Leeds"),
        )
    )
    creates: Any = {
        "profiles": {"Branch": {"description": "new branch"}},
        "edges": {
            "Store-9": {
                "profile": "Branch",
                "model": "edge6X0",
                "license": "Standard",
                "description": "till",
                "site": {"name": "Store 9", "city": "Leeds"},
            }
        },
    }
    planned = await plan_enterprise_save(client, None, creates=creates)
    assert planned.plan.findings == ()
    assert planned.plan.rounds == ()
