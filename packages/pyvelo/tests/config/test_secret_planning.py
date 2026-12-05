from typing import Any, Final

from engine_save_support import world
from enterprise_helpers import enterprise_client
from pyvelo.client.engine_save import plan_configuration_document
from pyvelo.client.enterprise_reads import plan_enterprise_save
from pyvelo.client.plan_send import ModuleTarget, SavePlan, send_save
from pyvelo.engine.contracts import ModuleStep, ObjectStep
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json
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

    client.insert_enterprise_service = dropping  # pyright: ignore[reportAttributeAccessIssue]
    result = await send_save(client, await plan_radius(client))
    assert (result.failed, list(result.lost)) == (None, ["services.radius[rad-1]"])
    assert RADIUS_PW not in repr(result)


async def test_a_tacacs_service_with_an_equal_secret_plans_nothing() -> None:
    client = enterprise_client()
    client.store.object_store.ciphertexts["{ENCRYPTED}t"] = "t4cacs-pw"
    handlers = client.store.object_store.handlers()
    tacacs: dict[str, Json] = {
        "type": "Tacacs",
        "sharedSecret": "{ENCRYPTED}t",
        "servers": [{"server": "10.0.0.6", "port": 49}],
    }
    _ = handlers["enterprise/insertEnterpriseService"](
        {"type": "tacacs", "name": "tac-1", "data": tacacs}
    )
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
