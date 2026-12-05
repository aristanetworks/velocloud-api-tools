from typing import Any, Final, cast

from engine_save_support import world
from enterprise_helpers import enterprise_client
from pyvelo.client.engine_save import plan_configuration_document
from pyvelo.client.enterprise_reads import plan_enterprise_save
from pyvelo.client.object_reads import read_objects
from pyvelo.client.plan_send import ModuleTarget, SavePlan, send_save
from pyvelo.engine.contracts import ModuleStep, ObjectStep
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json, is_dict
from pyvelo.engine.objects import OBJECT_KINDS, stored_objects
from pyvelo.engine.secrets import SecretCounts
from pyvelo.testing import MockVcoClient
from refs_helpers import CONFIG, DS_ID
from secret_support import provider_of

CIPHERTEXT: Final = "{ENCRYPTED}x"
DOCUMENT: Final[Json] = {"snmp": {"snmpv2c": {"community": {"_secret": "k"}}}}
TARGET: Final = ModuleTarget(profile_id=CONFIG)
RADIUS_PW: Final = "r4dius-pw"
RADIUS_DOCUMENT: Final[Json] = {
    "services": {
        "radius": {
            "rad-1": {
                "data": {
                    "type": "Radius",
                    "primary": {
                        "server": "10.0.0.5",
                        "port": 1812,
                        "secret": {"_secret": "k"},
                    },
                }
            }
        }
    }
}


def with_community(plain: str) -> MockVcoClient:
    client = world()
    client.store.object_store.ciphertexts[CIPHERTEXT] = plain
    client.store.rows[DS_ID]["data"]["snmp"] = {
        "snmpv2c": {
            "enabled": True,
            "community": CIPHERTEXT,
            "communityList": [],
            "allowedIp": [],
        }
    }
    return client


def modules_written(steps: tuple[tuple[object, ...], ...]) -> list[str]:
    return [s.module for r in steps for s in r if isinstance(s, ModuleStep)]


async def test_a_document_with_an_equal_reference_plans_nothing() -> None:
    planned = await plan_configuration_document(
        with_community("st0red-pw"),
        TARGET,
        {"deviceSettings": DOCUMENT},
        secrets=provider_of({"k": "st0red-pw"}),
    )
    assert "deviceSettings" not in modules_written(planned.plan.rounds)
    assert planned.secrets is not None
    assert planned.secrets.counts == SecretCounts(asks=1, decrypts=1)


async def test_a_document_with_a_different_reference_plans_one_write() -> None:
    planned = await plan_configuration_document(
        with_community("st0red-pw"),
        TARGET,
        {"deviceSettings": DOCUMENT},
        secrets=provider_of({"k": "0ther-pw"}),
    )
    assert modules_written(planned.plan.rounds) == ["deviceSettings"]
    assert planned.secrets is not None
    assert planned.secrets.counts == SecretCounts(asks=1, decrypts=1)
    assert "0ther-pw" not in repr(planned)


def services_of(planned: SavePlan) -> list[tuple[str, str]]:
    return [
        (s.kind, s.op)
        for r in planned.plan.rounds
        for s in r
        if isinstance(s, ObjectStep)
    ]


def service_rows(client: MockVcoClient, type_: str) -> list[dict[str, Any]]:
    return [
        o
        for o in client.store.objects.values()
        if o["object"] == "NETWORK_SERVICE" and o["type"] == type_
    ]


async def plan_radius(client: MockVcoClient) -> SavePlan:
    return await plan_enterprise_save(
        client, None, objects=RADIUS_DOCUMENT, secrets=provider_of({"k": RADIUS_PW})
    )


async def test_a_radius_service_with_a_referenced_secret_is_created() -> None:
    client = enterprise_client()
    planned = await plan_radius(client)
    assert refusals(planned.plan.findings) == ()
    assert services_of(planned) == [("services.radius", "insert")]
    assert RADIUS_PW not in repr(planned)
    result = await send_save(client, planned)
    assert result.ok, (result.failed, result.lost)
    (row,) = service_rows(client, "authentication")
    assert row["data"]["primary"]["secret"] == RADIUS_PW
    again = await plan_radius(client)
    assert (refusals(again.plan.findings), again.plan.rounds) == ((), ())


async def test_a_radius_secret_the_vco_dropped_is_a_lost_edit() -> None:
    client = enterprise_client()
    insert = client.insert_enterprise_service

    async def dropping(request: Any, **kwargs: Any) -> Any:
        del request.data["primary"]["secret"]
        return await insert(request, **kwargs)

    client.insert_enterprise_service = dropping  # pyright: ignore[reportAttributeAccessIssue] (a stand-in for the VCO's answer)
    result = await send_save(client, await plan_radius(client))
    assert (result.failed, list(result.lost)) == (None, ["services.radius[rad-1]"])
    assert RADIUS_PW not in repr(result)


TACACS: Final[dict[str, Json]] = {
    "type": "Tacacs",
    "sharedSecret": "{ENCRYPTED}t",
    "servers": [{"server": "10.0.0.6", "port": 49}],
}


def with_authentication_rows() -> MockVcoClient:
    client = enterprise_client()
    client.store.object_store.ciphertexts["{ENCRYPTED}t"] = "t4cacs-pw"
    insert = client.store.object_store.handlers()["enterprise/insertEnterpriseService"]
    radius: Json = {
        "type": "Radius",
        "primary": {"server": "10.0.0.5", "port": 1812, "secret": "{ENCRYPTED}r"},
    }
    _ = insert({"type": "authentication", "name": "rad-1", "data": radius})
    _ = insert({"type": "authentication", "name": "tac-1", "data": TACACS})
    return client


async def test_each_authentication_row_is_read_under_the_kind_its_data_type_names() -> (
    None
):
    rows = await read_objects(with_authentication_rows(), None, OBJECT_KINDS)
    services = stored_objects(rows)
    assert is_dict(services)
    held = services["services"]
    assert is_dict(held)
    names = {
        kind: [r["name"] for r in cast("list[dict[str, Json]]", held[kind])]
        for kind in ("radius", "tacacs")
    }
    assert names == {"radius": ["rad-1"], "tacacs": ["tac-1"]}


async def test_a_tacacs_insert_sends_the_authentication_type_and_its_data_type() -> (
    None
):
    client = enterprise_client()
    data: Json = {
        "sharedSecret": {"_secret": "k"},
        "servers": [{"server": "10.0.0.6", "port": 49}],
    }
    planned = await plan_enterprise_save(
        client,
        None,
        objects={"services": {"tacacs": {"tac-1": {"data": data}}}},
        secrets=provider_of({"k": "t4cacs-pw"}),
    )
    assert refusals(planned.plan.findings) == ()
    result = await send_save(client, planned)
    assert result.ok, (result.failed, result.lost)
    ((type_, data_type),) = [
        (params["type"], params["data"]["type"])
        for method, params in client.store.requests
        if method == "enterprise/insertEnterpriseService"
    ]
    assert (type_, data_type) == ("authentication", "Tacacs")


async def test_a_tacacs_service_with_an_equal_secret_plans_nothing() -> None:
    client = with_authentication_rows()
    tacacs = TACACS
    document: Json = {
        "services": {
            "tacacs": {"tac-1": {"data": {**tacacs, "sharedSecret": {"_secret": "k"}}}}
        }
    }
    planned = await plan_enterprise_save(
        client, None, objects=document, secrets=provider_of({"k": "t4cacs-pw"})
    )
    assert refusals(planned.plan.findings) == ()
    assert planned.plan.rounds == ()
    assert planned.secrets is not None
    assert planned.secrets.counts == SecretCounts(asks=1, decrypts=1)


async def test_aws_subscriptions_stay_read_only() -> None:
    document: Json = {"services": {"iaasSubscription": {"aws-1": {"data": {}}}}}
    planned = await plan_enterprise_save(enterprise_client(), None, objects=document)
    (found,) = refusals(planned.plan.findings)
    assert (found.rule, dict(found.data)) == (
        "kind_read_only",
        {"kind": "services.iaasSubscription"},
    )


async def test_a_tacacs_row_takes_a_radius_name_only_after_the_radius_row_goes() -> (
    None
):
    client = with_authentication_rows()
    data: Json = {**TACACS, "sharedSecret": {"_secret": "k"}}
    kept = await plan_enterprise_save(
        client,
        None,
        objects={"services": {"tacacs": {"rad-1": {"data": data}}}},
        secrets=provider_of({"k": "t4cacs-pw"}),
    )
    assert [f.rule for f in refusals(kept.plan.findings)] == [
        "names_differ_only_in_case"
    ]
    moved = await plan_enterprise_save(
        client,
        None,
        objects={
            "services": {
                "radius": {"rad-1": {"_op": "delete"}},
                "tacacs": {"rad-1": {"data": data}},
            }
        },
        secrets=provider_of({"k": "t4cacs-pw"}),
    )
    assert refusals(moved.plan.findings) == ()
    assert services_of(moved) == [
        ("services.radius", "delete"),
        ("services.tacacs", "insert"),
    ]
    result = await send_save(client, moved)
    assert result.ok, (result.failed, result.lost)
