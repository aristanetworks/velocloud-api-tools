import sys
from dataclasses import replace
from typing import TYPE_CHECKING, Any, Final, cast

from engine_save_support import world
from pyvelo.config import ConfigPipeline
from pyvelo.config.providers import CommandProvider
from pyvelo.engine.compose import compose_levels
from pyvelo.engine.contracts import ModuleStep
from pyvelo.engine.document import Context, compose
from pyvelo.engine.export import named
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.engine.secrets import MASK
from pyvelo.testing import MockVcoClient
from refs_helpers import AUTH, CONFIG, DS_ID

if TYPE_CHECKING:
    from pyvelo.client.models.configuration.device_settings.root import EdgeSnmp
    from pyvelo.engine.json import Json

STORED: Final = "st0red-community"
NEW: Final = "n3w-community"
UPDATE: Final = "configuration/updateConfigurationModule"
DEVICE_SETTINGS: Final = "deviceSettings"


def with_snmp(client: MockVcoClient) -> MockVcoClient:
    client.store.rows[DS_ID]["data"]["snmp"] = {
        "snmpv2c": {
            "enabled": True,
            "community": STORED,
            "communityList": [],
            "allowedIp": [],
        }
    }
    return client


def snmp_sent(client: MockVcoClient) -> list[Any]:
    return [
        params["_update"]["data"]["snmp"]["snmpv2c"]
        for method, params in client.store.requests
        if method == UPDATE
    ]


async def test_no_secret_read_or_set_is_in_the_state_the_plan_or_the_result() -> None:
    client = with_snmp(world())
    pipeline = ConfigPipeline(client)
    loaded = await pipeline.load_profile(CONFIG)
    async with pipeline.edit(loaded) as draft:
        snmp = cast("EdgeSnmp", draft.device_settings.snmp)
        snmp.v2c.community = NEW
        snmp.v2c.enabled = False
    state = draft.state
    assert state is not None
    planned = await pipeline.plan(state)
    result = await pipeline.save(state)
    assert result.ok
    assert [(s["community"], s["enabled"]) for s in snmp_sent(client)] == [(NEW, False)]
    shown = [repr(loaded), repr(state), repr(planned), repr(result)]
    assert [s for s in shown if STORED in s or NEW in s] == []


async def test_a_mask_in_a_document_is_no_edit() -> None:
    client = with_snmp(world())
    pipeline = ConfigPipeline(client)
    masked: Json = {"snmp": {"snmpv2c": {"community": MASK}}}
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), masked, at="deviceSettings"
    )
    assert (await pipeline.plan(state)).plan.rounds == ()
    beside: Json = {"snmp": {"snmpv2c": {"community": MASK, "enabled": False}}}
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), beside, at="deviceSettings"
    )
    assert (await pipeline.save(state)).ok
    assert [(s["community"], s["enabled"]) for s in snmp_sent(client)] == [
        (STORED, False)
    ]


RADIUS: Final = "r4dius-shared"


def with_radius() -> MockVcoClient:
    row = {
        "id": 9703,
        "configurationId": CONFIG,
        "moduleId": DS_ID,
        "enterpriseObjectId": 703,
        "ref": "deviceSettings:authentication",
        "logicalId": AUTH,
        "name": "radius-1",
        "type": "authentication",
        "object": "NETWORK_SERVICE",
        "data": {"sharedSecret": RADIUS},
    }
    return with_snmp(world(ds_refs={"deviceSettings:authentication": row}))


async def test_no_ref_row_secret_is_in_the_state_the_plan_or_the_result() -> None:
    client = with_radius()
    pipeline = ConfigPipeline(client)
    loaded = await pipeline.load_profile(CONFIG)
    async with pipeline.edit(loaded) as draft:
        snmp = cast("EdgeSnmp", draft.device_settings.snmp)
        snmp.v2c.enabled = False
    state = draft.state
    assert state is not None
    planned = await pipeline.plan(state)
    result = await pipeline.save(state)
    assert result.ok
    assert [s.step.refs for s in result.sent if isinstance(s.step, ModuleStep)] != []
    shown = [repr(loaded), repr(state), repr(planned), repr(result)]
    assert [s for s in shown if RADIUS in s] == []


async def test_no_ref_row_secret_is_in_a_module_document_plan() -> None:
    document: Json = {"snmp": {"snmpv2c": {"enabled": False}}}
    pipeline = ConfigPipeline(with_radius())
    state = await pipeline.load_profile(CONFIG)
    state = await pipeline.apply(state, document, at="deviceSettings")
    planned = await pipeline.plan(state)
    assert planned.plan.rounds != ()
    assert RADIUS not in repr(planned)


async def test_a_draft_secret_and_a_provider_reference_resolve_in_one_run() -> None:
    client = with_snmp(world())
    provider = CommandProvider([sys.executable, "-c", "print('pw')"])
    pipeline = ConfigPipeline(client, secrets=provider)
    state = await pipeline.load_profile(CONFIG)
    async with pipeline.edit(state) as draft:
        snmp = cast("EdgeSnmp", draft.device_settings.snmp)
        snmp.v2c.community = NEW
    assert draft.state is not None
    listed: Json = {"snmp": {"snmpv2c": {"communityList": [{"_secret": "k"}]}}}
    state = await pipeline.apply(draft.state, listed, at="deviceSettings")
    result = await pipeline.save(state)
    assert result.ok
    (sent,) = snmp_sent(client)
    assert (sent["community"], sent["communityList"]) == (NEW, ["pw"])


async def test_saving_twice_plans_nothing_the_second_time() -> None:
    client = with_snmp(world())
    provider = CommandProvider([sys.executable, "-c", "print('pw')"])
    pipeline = ConfigPipeline(client, secrets=provider)
    document: Json = {"snmp": {"snmpv2c": {"community": {"_secret": "k"}}}}
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), document, at="deviceSettings"
    )
    assert (await pipeline.save(state)).ok
    again = await pipeline.apply(
        await pipeline.load_profile(CONFIG), document, at="deviceSettings"
    )
    assert (await pipeline.plan(again)).plan.rounds == ()


class CountingProvider:
    def __init__(self) -> None:
        self.asked: list[str] = []

    async def value(self, key: str) -> str | None:
        self.asked.append(key)
        return "pw"


async def test_a_replan_after_the_vco_changed_is_counted_in_the_one_run() -> None:
    client = with_snmp(world())
    client.store.object_store.ciphertexts["{ENCRYPTED}x"] = "old"
    snmp = client.store.rows[DS_ID]["data"]["snmp"]["snmpv2c"]
    snmp["community"] = "{ENCRYPTED}x"
    provider = CountingProvider()
    pipeline = ConfigPipeline(client, secrets=provider)
    document: Json = {"snmp": {"snmpv2c": {"community": {"_secret": "k"}}}}
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), document, at="deviceSettings"
    )

    def widen(row: dict[str, Any]) -> None:
        row["data"]["snmp"]["snmpv2c"]["allowedIp"] = ["10.0.0.1"]

    client.store.other_writer(DS_ID, widen)
    provider.asked.clear()
    result = await pipeline.save(state)
    assert result.ok
    assert [s["community"] for s in snmp_sent(client)] == ["pw"]
    assert provider.asked == ["k"]
    assert (result.secrets.asks, result.secrets.decrypts) == (1, 1)


OLD_LISTED: Final = "{ENCRYPTED}old-listed"
NEW_ENCRYPTED: Final = "{ENCRYPTED}new-community"


async def test_two_applies_hold_the_levels_as_stated_and_plan_the_new_secret() -> None:
    client = with_snmp(world())
    snmp = client.store.rows[DS_ID]["data"]["snmp"]["snmpv2c"]
    snmp["community"] = "{ENCRYPTED}old-community"
    snmp["communityList"] = [OLD_LISTED]
    pipeline = ConfigPipeline(client)
    loaded = await pipeline.load_profile(CONFIG)
    root = schema_of(MODULE_ROOTS[DEVICE_SETTINGS])
    scope = Scope("profile", DEVICE_SETTINGS)
    exported = named(root, loaded.units[DEVICE_SETTINGS].raw, scope)
    stated: Json = {"snmp": {"snmpv2c": {"community": NEW_ENCRYPTED}}}
    state = await pipeline.apply(loaded, exported, at=DEVICE_SETTINGS)
    state = await pipeline.apply(state, stated, at=DEVICE_SETTINGS)
    assert state.documents == {DEVICE_SETTINGS: (exported, stated)}
    assert "{ENCRYPTED}" not in repr(replace(state, documents={}))
    ctx, raw = Context(scope), loaded.units[DEVICE_SETTINGS].raw
    composed = compose_levels(root, (exported, stated), ctx=ctx, stored=raw)
    assert "{ENCRYPTED}" not in repr(composed.document)
    assert "{ENCRYPTED}" not in repr(
        compose(root, exported, stated, ctx=ctx, stored=raw)
    )
    (step,) = [
        s
        for each in (await pipeline.plan(state)).plan.rounds
        for s in each
        if isinstance(s, ModuleStep) and s.module == DEVICE_SETTINGS
    ]
    sent = cast("Any", step.data)["snmp"]["snmpv2c"]
    assert (sent["community"], sent["communityList"]) == (NEW_ENCRYPTED, [OLD_LISTED])
    held = _passphrases(client.store.rows[DS_ID]["data"])
    assert any(held)
    assert _passphrases(cast("Any", step.data)) == held


def _passphrases(data: Any) -> list[str | None]:
    return [
        interface.get("passphrase")
        for model in data["models"].values()
        for interface in model["lan"]["interfaces"]
    ]
