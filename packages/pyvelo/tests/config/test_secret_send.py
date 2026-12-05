from dataclasses import replace
from typing import Any, Final

from engine_save_support import world
from pyvelo.client.engine_save import plan_configuration_document
from pyvelo.client.plan_send import (
    ConfigurationPlan,
    ModuleTarget,
    SaveResult,
    UnsentValues,
    send_plan,
)
from pyvelo.engine.contracts import ModuleStep
from pyvelo.engine.json import Json, is_dict
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.schedule import Plan
from pyvelo.engine.secrets import reference
from pyvelo.testing import MockVcoClient
from refs_helpers import CONFIG, DS_ID
from secret_support import provider_of

CIPHERTEXT: Final = "{ENCRYPTED}x"
OLD: Final = "0ld-community"
NEW: Final = "n3w-community"
UPDATE: Final = "configuration/updateConfigurationModule"
TARGET: Final = ModuleTarget(profile_id=CONFIG)
DOCUMENT: Final[Json] = {
    "snmp": {"snmpv2c": {"community": {"_secret": "k"}, "enabled": False}}
}
COMMUNITY: Final = Path(
    (FieldStep("snmp"), FieldStep("snmpv2c"), FieldStep("community"))
)

type Run = tuple[MockVcoClient, ConfigurationPlan, SaveResult]


def with_community() -> MockVcoClient:
    client = world()
    client.store.object_store.ciphertexts[CIPHERTEXT] = OLD
    client.store.rows[DS_ID]["data"]["snmp"] = {
        "snmpv2c": {
            "enabled": True,
            "community": CIPHERTEXT,
            "communityList": [],
            "allowedIp": [],
        }
    }
    return client


def communities_sent(client: MockVcoClient) -> list[Any]:
    return [
        params["_update"]["data"]["snmp"]["snmpv2c"]["community"]
        for method, params in client.store.requests
        if method == UPDATE
    ]


async def planned_for(client: MockVcoClient) -> ConfigurationPlan:
    return await plan_configuration_document(
        client, TARGET, {"deviceSettings": DOCUMENT}, secrets=provider_of({"k": NEW})
    )


async def changed() -> Run:
    client = with_community()
    planned = await planned_for(client)
    return client, planned, await send_plan(client, TARGET, planned)


async def dropped() -> Run:
    client = with_community()
    update = client.update_configuration_module

    async def keeping(request: Any, **kwargs: Any) -> Any:
        request.update.data["snmp"]["snmpv2c"]["community"] = CIPHERTEXT
        return await update(request, **kwargs)

    client.update_configuration_module = keeping  # pyright: ignore[reportAttributeAccessIssue]
    planned = await planned_for(client)
    return client, planned, await send_plan(client, TARGET, planned)


async def unknown() -> Run:
    client = with_community()
    planned = await planned_for(client)
    step = next(s for r in planned.plan.rounds for s in r)
    assert isinstance(step, ModuleStep)
    assert is_dict(step.data)
    data: Json = {
        **step.data,
        "snmp": {"snmpv2c": {"community": reference("unknown"), "enabled": False}},
    }
    edited = replace(
        planned, plan=Plan(((replace(step, data=data),),), planned.plan.findings)
    )
    return client, edited, await send_plan(client, TARGET, edited)


async def test_a_changed_reference_sends_the_provider_value_and_reads_as_held() -> None:
    client, _, result = await changed()
    assert result.ok
    assert communities_sent(client) == [NEW]
    assert result.lost == {}


async def test_a_secret_the_vco_dropped_is_a_lost_edit() -> None:
    _, _, result = await dropped()
    assert not result.ok
    assert [e.path for e in result.lost["deviceSettings"]] == [COMMUNITY]


async def test_a_reference_with_no_value_is_never_sent() -> None:
    client, _, result = await unknown()
    assert result.failed is not None
    assert isinstance(result.failed[1], UnsentValues)
    assert communities_sent(client) == []


async def test_the_result_counts_asks_and_decrypts() -> None:
    _, _, result = await changed()
    assert result.secrets.asks == 1
    assert result.secrets.decrypts >= 1


async def test_no_secret_in_any_repr() -> None:
    shown: list[str] = []
    for _, planned, result in [await changed(), await dropped(), await unknown()]:
        shown.extend([repr(planned), repr(result)])
        shown.extend(repr(f.data) for f in result.findings)
        if result.failed is not None:
            shown.append(str(result.failed[1]))
    assert [s for s in shown if NEW in s or OLD in s] == []
