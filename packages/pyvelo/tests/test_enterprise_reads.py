from typing import Any

from enterprise_helpers import (
    P1,
    P2,
    PRIMARY,
    SERVERS,
    add_security_object,
    enterprise_client,
    flat_steps,
    insert_dns,
    provider_document,
)
from hub_helpers import HUB_A, HUB_B, Hub
from pyvelo.client.enterprise_reads import plan_enterprise_save
from pyvelo.client.object_reads import object_usage, read_objects
from pyvelo.client.plan_send import ModuleTarget
from pyvelo.client.schemas.edge import CreateEdge, Site
from pyvelo.client.schemas.enterprise import (
    GetEnterpriseService,
)
from pyvelo.client.schemas.profiles import CreateProfile
from pyvelo.core.enums import ModelNumber
from pyvelo.engine.contracts import CallStep, ModuleStep, ObjectStep, placeholder
from pyvelo.engine.findings import refusals
from pyvelo.engine.objects import OBJECT_KINDS
from segment_helpers import GLOBAL, GUEST


async def test_read_objects_lists_each_kind_once_as_the_vco_answers_it() -> None:
    client = enterprise_client()
    object_id = await insert_dns(client, "Corp")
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


async def test_read_objects_lists_each_security_kind_apart() -> None:
    client = enterprise_client()
    seeded = {
        "object_groups.address": ("address_group", "Servers"),
        "security_objects.service_group": ("securityServiceGroup", "Group"),
        "security_objects.idps": ("idps", "Strict"),
        "security_objects.url_category_filtering": ("urlCategoryFiltering", "Cats"),
        "security_objects.url_reputation_filtering": (
            "urlReputationFiltering",
            "Reputation",
        ),
        "security_objects.malicious_ip_filtering": ("maliciousIpFiltering", "Bad"),
    }
    for type_text, name in seeded.values():
        _ = add_security_object(client, type_text, name, {})
    rows = await read_objects(client, None, OBJECT_KINDS)
    assert {
        kind: [r["name"] for r in rows[kind] if isinstance(r, dict)] for kind in seeded
    } == {kind: [name] for kind, (_, name) in seeded.items()}


async def test_object_usage_answers_the_configuration_rows_and_nothing_for_groups() -> (
    None
):
    client = enterprise_client((P1, "P1"))
    object_id = await insert_dns(client, "Corp")
    planned = await plan_enterprise_save(
        client,
        None,
        configurations={ModuleTarget(profile_id=P1): provider_document("Corp")},
    )
    assert refusals(planned.plan.findings) == ()
    (write,) = [s for s in flat_steps(planned) if isinstance(s, ModuleStep)]
    client.store.rows[P1 + 10]["refs"] = write.refs
    (used,) = await object_usage(client, None, "services.dns", object_id)
    assert isinstance(used, dict)
    assert (used["id"], used["moduleId"]) == (P1, P1 + 10)
    assert await object_usage(client, None, "object_groups.address", object_id) == ()


async def test_a_dns_service_created_and_named_by_a_profile_plans_two_rounds() -> None:
    client = enterprise_client((P1, "P1"))
    objects: Any = {"services": {"dns": {"Branch DNS": dict(SERVERS)}}}
    planned = await plan_enterprise_save(
        client,
        None,
        objects=objects,
        configurations={ModuleTarget(profile_id=P1): provider_document("Branch DNS")},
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
    client = enterprise_client((P1, "P1"), (P2, "P2"))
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
    client = enterprise_client()
    a = await insert_dns(client, "A")
    b = await insert_dns(client, "B")
    rows = {o["id"]: o["logicalId"] for o in client.store.objects.values()}
    objects: Any = {
        "services": {"dns": {"A": {"logicalId": rows[b]}, "B": {"logicalId": rows[a]}}}
    }
    planned = await plan_enterprise_save(client, None, objects=objects)
    assert refusals(planned.plan.findings) == ()
    writes = [
        (s.op, s.id, s.row["name"] if isinstance(s.row, dict) else None)
        for s in flat_steps(planned)
    ]
    assert writes == [
        ("update", a, f"A ~{rows[a][:8]}"),
        ("update", b, "A"),
        ("update", a, "B"),
    ]
    assert [len(each) for each in planned.plan.rounds] == [1, 1, 1]


async def test_a_delete_of_a_group_notes_that_its_usage_is_not_read() -> None:
    client = enterprise_client()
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
    (step,) = flat_steps(planned)
    assert (step.kind, step.op) == ("object_groups.address", "delete")


async def test_objects_stated_as_the_store_holds_them_plan_nothing() -> None:
    client = enterprise_client()
    _ = await insert_dns(client, "Corp")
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
    client = enterprise_client((P1, "P1"))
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
                "license": "SKU-1",
                "description": "till",
                "site": {"name": "Store 9", "city": "Leeds"},
            }
        },
    }
    planned = await plan_enterprise_save(client, None, creates=creates)
    assert planned.plan.findings == ()
    assert planned.plan.rounds == ()
