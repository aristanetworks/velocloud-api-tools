from typing import TYPE_CHECKING, Annotated, Any, Final, cast

import pytest
from engine_save_support import in_global, world
from pydantic import MISSING, Field
from pyvelo.client.engine_save import plan_configuration_document
from pyvelo.client.plan_send import ConfigurationPlan, ModuleTarget
from pyvelo.config import ConfigPipeline, ConfigState
from pyvelo.core import Secret, VcoModel
from pyvelo.engine.contracts import ModuleStep
from pyvelo.engine.findings import PlanRefused, refusals
from pyvelo.engine.grammar import parse
from pyvelo.engine.parsed import Mask, Refused, Stated, Statement
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.schema import schema_of
from pyvelo.testing import MockVcoClient
from refs_helpers import CONFIG, DS_ID
from segment_helpers import GLOBAL

if TYPE_CHECKING:
    from pyvelo.client.models.configuration.device_settings.root import EdgeSnmp
    from pyvelo.engine.json import Json

SECRET: Final = "s3cret-community"
ENCRYPTED: Final = "{ENCRYPTED}abc"
UPDATE: Final = "configuration/updateConfigurationModule"
COMMUNITY: Final = Path(
    (FieldStep("snmp"), FieldStep("snmpv2c"), FieldStep("community"))
)


def with_snmp(client: MockVcoClient) -> MockVcoClient:
    client.store.rows[DS_ID]["data"]["snmp"] = {
        "snmpv2c": {
            "enabled": True,
            "community": "old",
            "communityList": [],
            "allowedIp": [],
        }
    }
    return client


async def drafted() -> tuple[MockVcoClient, ConfigPipeline, ConfigState]:
    client = with_snmp(world())
    pipeline = ConfigPipeline(client)
    state = await pipeline.load_profile(CONFIG)
    async with pipeline.edit(state) as draft:
        snmp = cast("EdgeSnmp", draft.device_settings.snmp)
        snmp.v2c.community = SECRET
    assert draft.state is not None
    return client, pipeline, draft.state


def community(data: Any) -> object:
    return data["snmp"]["snmpv2c"]["community"]


def settings_step(planned: ConfigurationPlan) -> ModuleStep:
    (step,) = [
        s
        for each in planned.plan.rounds
        for s in each
        if isinstance(s, ModuleStep) and s.module == "deviceSettings"
    ]
    return step


async def test_a_secret_set_in_a_draft_is_a_reference_in_its_document() -> None:
    _, _, state = await drafted()
    (document,) = state.documents["deviceSettings"]
    held = community(document)
    assert isinstance(held, dict)
    assert set(held) == {"_secret"}
    key = held["_secret"]
    assert isinstance(key, str)
    assert state.secrets.value(key) == SECRET
    assert SECRET not in repr(state)


async def test_a_reference_is_filled_only_in_the_request_sent() -> None:
    client, pipeline, state = await drafted()
    planned = await pipeline.plan(state)
    (document,) = state.documents["deviceSettings"]
    assert community(settings_step(planned).data) == community(document)
    assert SECRET not in repr(planned)
    result = await pipeline.save(state)
    assert result.ok
    sent = [params for method, params in client.store.requests if method == UPDATE]
    assert [community(params["_update"]["data"]) for params in sent] == [SECRET]
    assert SECRET not in repr(result)
    assert SECRET not in repr(state.documents)


async def test_a_literal_secret_read_from_a_document_is_refused() -> None:
    client = with_snmp(world())
    pipeline = ConfigPipeline(client)
    state = await pipeline.load_profile(CONFIG)
    literal: Json = {"snmp": {"snmpv2c": {"community": SECRET}}}
    with pytest.raises(PlanRefused) as caught:
        _ = await pipeline.apply(state, literal, at="deviceSettings")
    (found,) = caught.value.findings
    assert (found.rule, found.path) == ("literal_secret", COMMUNITY)
    assert SECRET not in repr(caught.value.findings)


async def test_a_reference_at_a_field_that_is_no_secret_is_refused() -> None:
    client = world()
    pipeline = ConfigPipeline(client)
    state = await pipeline.load_profile(CONFIG)
    key = state.secrets.put(SECRET)
    stated = in_global("rules", {"web": {"match": {"sip": {"_secret": key}}}})
    with pytest.raises(PlanRefused) as caught:
        _ = await pipeline.apply(state, stated, at="QOS")
    (found,) = caught.value.findings
    assert found.rule == "reference_not_secret"
    assert found.path == Path(
        (
            FieldStep("segments"),
            ItemStep(GLOBAL[1]),
            FieldStep("rules"),
            ItemStep("web"),
            FieldStep("match"),
            FieldStep("sip"),
        )
    )


async def test_a_stored_encrypted_value_restated_applies_and_plans_no_write() -> None:
    client = with_snmp(world())
    client.store.rows[DS_ID]["data"]["snmp"]["snmpv2c"]["community"] = ENCRYPTED
    pipeline = ConfigPipeline(client)
    state = await pipeline.load_profile(CONFIG)
    restated: Json = {"snmp": {"snmpv2c": {"community": ENCRYPTED}}}
    state = await pipeline.apply(state, restated, at="deviceSettings")
    assert (await pipeline.plan(state)).plan.rounds == ()


async def test_a_list_of_secrets_set_in_a_draft_holds_a_reference_per_item() -> None:
    client = with_snmp(world())
    pipeline = ConfigPipeline(client)
    state = await pipeline.load_profile(CONFIG)
    async with pipeline.edit(state) as draft:
        snmp = cast("EdgeSnmp", draft.device_settings.snmp)
        snmp.v2c.community_list = [SECRET, "other"]
    assert draft.state is not None
    (document,) = draft.state.documents["deviceSettings"]
    listed = cast("Any", document)["snmp"]["snmpv2c"]["communityList"]
    assert [set(item) for item in listed] == [{"_secret"}, {"_secret"}]
    assert SECRET not in repr(draft.state)
    result = await pipeline.save(draft.state)
    assert result.ok
    sent = [params for method, params in client.store.requests if method == UPDATE]
    assert [
        params["_update"]["data"]["snmp"]["snmpv2c"]["communityList"] for params in sent
    ] == [[SECRET, "other"]]


async def test_a_literal_secret_in_a_planned_document_is_refused() -> None:
    client = with_snmp(world())
    literal: Json = {"snmp": {"snmpv2c": {"community": SECRET}}}
    planned = await plan_configuration_document(
        client, ModuleTarget(profile_id=CONFIG), {"deviceSettings": literal}
    )
    (found,) = refusals(planned.plan.findings)
    assert (found.rule, found.path) == ("literal_secret", COMMUNITY)
    assert SECRET not in repr(planned)


async def test_an_encrypted_value_in_a_list_of_secrets_is_accepted() -> None:
    client = with_snmp(world())
    pipeline = ConfigPipeline(client)
    state = await pipeline.load_profile(CONFIG)
    listed: Json = {"snmp": {"snmpv2c": {"communityList": [ENCRYPTED, "***"]}}}
    _ = await pipeline.apply(state, listed, at="deviceSettings")
    literal: Json = {"snmp": {"snmpv2c": {"communityList": [ENCRYPTED, SECRET]}}}
    with pytest.raises(PlanRefused) as caught:
        _ = await pipeline.apply(state, literal, at="deviceSettings")
    (found,) = caught.value.findings
    assert found.rule == "literal_secret"
    assert SECRET not in repr(caught.value.findings)


class _Refs(VcoModel):
    data: Annotated[dict[str, Any] | MISSING, Secret()] = MISSING
    many: Annotated[list[str], Secret()] = Field(default_factory=list)


REFS = schema_of(_Refs)


def _statement(document: "Json", wire: str) -> Statement:
    (found,) = [
        item.value
        for item in parse(REFS, document, None).body.stated
        if isinstance(item, Stated) and item.field.wire == wire
    ]
    return found


def test_a_reference_at_a_dict_secret_is_refused() -> None:
    found = _statement({"data": {"_secret": "k"}}, "data")
    assert isinstance(found, Refused)
    assert found.rule == "reference_not_scalar"


def test_a_mask_at_a_dict_secret_is_still_a_mask() -> None:
    assert isinstance(_statement({"data": "***"}, "data"), Mask)


def test_a_reference_in_a_list_secret_item_is_given() -> None:
    found = _statement({"many": ["{ENCRYPTED}a", {"_secret": "k"}]}, "many")
    assert not isinstance(found, Refused)
