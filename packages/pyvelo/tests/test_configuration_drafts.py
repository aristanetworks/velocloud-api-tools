import itertools
import uuid
from collections.abc import Generator, Mapping
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any, cast
from unittest import mock

import pytest
from engine_save_support import (
    GLOBAL_NAME,
    MODULE_IDS,
    TARGETS,
    global_rules,
    hub_b_on_a_profile_without_global,
    in_global,
    profile_with_a_used_hub,
    updates,
    world,
)
from hub_helpers import HUB_B
from pyvelo.client.engine_save import (
    ConfigurationDraft,
    edit_configuration,
    plan_configuration_document,
    plan_draft,
    save_draft,
)
from pyvelo.client.models.configuration import DeviceSettingsData, QosData
from pyvelo.client.models.configuration.device_settings.segment import VpnHub
from pyvelo.client.models.configuration.firewall.rules import FirewallOutboundRule
from pyvelo.client.plan_send import ConfigurationPlan, ModuleTarget
from pyvelo.engine.contracts import CallStep, ModuleStep
from pyvelo.engine.draft import DraftClosed, UnitKey
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json
from pyvelo.engine.roles import RoleKey
from pyvelo.engine.schema import schema_of
from pyvelo.engine.views import items, segment_entry
from pyvelo.testing import MockVcoClient
from refs_helpers import CONFIG, DS_ID
from segment_helpers import GUEST

from .engine.test_draft_layers import c6_holds

if TYPE_CHECKING:
    from pyvelo.core.layers import Edge

GUEST_NAME = GUEST[1]


@contextmanager
def fresh_ids() -> Generator[None]:
    counter = itertools.count(1)
    made = mock.patch.object(
        uuid, "uuid4", side_effect=lambda: uuid.UUID(int=next(counter))
    )
    with made:
        yield


async def plans_alike(
    client: MockVcoClient,
    target: ModuleTarget,
    draft: ConfigurationDraft,
    documents: Mapping[str, Json],
) -> ConfigurationPlan:
    with fresh_ids():
        mine = await plan_draft(client, target, draft)
    with fresh_ids():
        theirs = await plan_configuration_document(client, target, documents)
    assert refusals(mine.plan.findings) == ()
    assert mine.plan.findings == theirs.plan.findings
    assert mine.plan.rounds == theirs.plan.rounds
    assert mine.plan.rounds
    return mine


def deny(name: str) -> FirewallOutboundRule:
    return FirewallOutboundRule.model_validate(
        {"name": name, "match": {}, "action": {"allow_or_deny": "deny"}}
    )


async def test_a_firewall_rule_added_on_a_profile_plans_as_its_document() -> None:
    client, target = world(), TARGETS["profile"]
    async with edit_configuration(client, target) as draft:
        segment_entry(draft.firewall, GLOBAL_NAME).outbound.append(deny("web"))
    added: Any = {"_op": "add", "match": {}, "action": {"allow_or_deny": "deny"}}
    planned = await plans_alike(
        client, target, draft, {"firewall": in_global("outbound", {"web": added})}
    )
    ((step,),) = planned.plan.rounds
    assert isinstance(step, ModuleStep)
    data: Any = step.data
    assert [r["name"] for r in global_rules(data, "outbound")] == ["a", "b", "web"]


async def test_a_business_policy_rule_changed_on_an_edge_plans_as_its_document() -> (
    None
):
    client, target = world(), TARGETS["edge"]
    async with edit_configuration(client, target) as draft:
        items(segment_entry(draft.qos, GLOBAL_NAME).rules)["web"].match.proto = 6
    planned = await plans_alike(
        client,
        target,
        draft,
        {"QOS": in_global("rules", {"web": {"match": {"proto": 6}}})},
    )
    ((step,),) = planned.plan.rounds
    assert isinstance(step, ModuleStep)
    assert (step.module, step.id) == ("QOS", MODULE_IDS["edge", "QOS"])


async def test_a_qos_rule_set_local_on_an_edge_plans_the_pinned_write() -> None:
    client, target = world(), TARGETS["edge"]
    async with edit_configuration(client, target) as draft:
        qos = cast("QosData[Edge]", draft.qos)
        _ = qos.service_rate_limit.localize()
        assert draft.profile is not None
        assert draft.profile.qos.service_rate_limit.value == 1
    pinned: Any = {
        "serviceRateLimit": {
            "_pin": {"enabled": False, "inputType": "percent", "value": 1}
        }
    }
    assert draft.documents() == {"QOS": pinned}
    planned = await plans_alike(client, target, draft, {"QOS": pinned})
    ((step,),) = planned.plan.rounds
    assert isinstance(step, ModuleStep)
    data: Any = step.data
    assert data["serviceRateLimit"] == pinned["serviceRateLimit"]["_pin"]


async def test_a_hub_added_to_a_profile_segment_plans_the_role_call_before_the_write() -> (  # noqa: E501 (a test's name)
    None
):
    client = await profile_with_a_used_hub()
    hub_b_on_a_profile_without_global(client)
    target = TARGETS["profile"]
    raw: Json = client.store.rows[DS_ID]["data"]
    async with edit_configuration(client, target) as draft:
        vpn = segment_entry(draft.device_settings, GUEST_NAME).vpn
        vpn.enabled = True
        vpn.hub_edges.enabled = True
        vpn.hub_edges.vpn_hubs.append(
            VpnHub(
                name=HUB_B.name,
                type_="edgeHub",
                logical_id=uuid.UUID(HUB_B.logical_id),
            )
        )
    key = UnitKey("deviceSettings", "profile")
    c6_holds(draft.draft, key, schema_of(DeviceSettingsData), raw, None)
    added: Any = {
        HUB_B.logical_id: {"_op": "add", "name": HUB_B.name, "type": "edgeHub"}
    }
    vpn_document: Any = {
        "enabled": True,
        "hub_edges": {"enabled": True, "vpn_hubs": added},
    }
    planned = await plans_alike(
        client,
        target,
        draft,
        {"deviceSettings": {"segments": {GUEST_NAME: {"vpn": vpn_document}}}},
    )
    (call,), (write,) = planned.plan.rounds
    assert isinstance(call, CallStep)
    assert (call.key, call.enable) == (
        RoleKey(HUB_B.logical_id, CONFIG, GUEST[0], "hub"),
        True,
    )
    assert isinstance(write, ModuleStep)
    assert write.module == "deviceSettings"


async def test_a_draft_that_cancels_out_plans_no_rounds() -> None:
    client, target = world(), TARGETS["profile"]
    async with edit_configuration(client, target) as draft:
        rules = segment_entry(draft.firewall, GLOBAL_NAME).outbound
        rules.append(deny("Tmp"))
        del items(rules)["Tmp"]
    assert draft.documents() == {}
    planned = await plan_draft(client, target, draft)
    assert planned.plan.rounds == ()
    assert await save_draft(client, target, draft) is None
    assert updates(client) == []


async def test_save_draft_of_one_module_writes_it_and_a_second_read_plans_nothing() -> (
    None
):
    client, target = world(), TARGETS["edge"]
    async with edit_configuration(client, target) as draft:
        items(segment_entry(draft.firewall, GLOBAL_NAME).outbound)[
            "a"
        ].action.allow_or_deny = "deny"
    written = await save_draft(client, target, draft)
    assert written is not None
    (sent,) = updates(client)
    assert sent["id"] == MODULE_IDS["edge", "firewall"]
    stored = client.store.rows[MODULE_IDS["edge", "firewall"]]["data"]
    (rule,) = [r for r in global_rules(stored, "outbound") if r["name"] == "a"]
    assert rule["action"]["allow_or_deny"] == "deny"
    again = await plan_draft(client, target, draft)
    assert again.plan.rounds == ()
    async with edit_configuration(client, target) as reread:
        held = items(segment_entry(reread.firewall, GLOBAL_NAME).outbound)["a"]
        assert held.action.allow_or_deny == "deny"
    assert reread.documents() == {}


async def test_save_draft_of_two_modules_raises() -> None:
    client, target = world(), TARGETS["edge"]
    async with edit_configuration(client, target) as draft:
        segment_entry(draft.firewall, GLOBAL_NAME).outbound.append(deny("web"))
        items(segment_entry(draft.qos, GLOBAL_NAME).rules)["web"].match.proto = 6
    assert set(draft.documents()) == {"firewall", "QOS"}
    with pytest.raises(ValueError, match="plan_draft"):
        _ = await save_draft(client, target, draft)
    assert updates(client) == []


async def test_save_draft_of_device_settings_raises_and_sends_nothing() -> None:
    client = world()
    hub_b_on_a_profile_without_global(client)
    target = TARGETS["profile"]
    async with edit_configuration(client, target) as draft:
        segment_entry(draft.device_settings, GUEST_NAME).vpn.enabled = True
    assert set(draft.documents()) == {"deviceSettings"}
    with pytest.raises(ValueError, match="deviceSettings"):
        _ = await save_draft(client, target, draft)
    assert updates(client) == []


async def test_a_draft_whose_block_raises_gives_no_documents() -> None:
    client, target = world(), TARGETS["profile"]
    held: list[ConfigurationDraft] = []

    async def block() -> None:
        async with edit_configuration(client, target) as draft:
            held.append(draft)
            segment_entry(draft.firewall, GLOBAL_NAME).outbound.append(deny("web"))
            raise KeyError("stop")

    with pytest.raises(KeyError):
        await block()
    (draft,) = held
    assert draft.documents() == {}


async def test_a_module_the_configuration_lacks_raises_on_access() -> None:
    client = world()
    async with edit_configuration(client, TARGETS["edge"]) as draft:
        with pytest.raises(LookupError):
            _ = draft.device_settings
        assert draft.profile is not None
        assert draft.profile.device_settings is not None
    async with edit_configuration(client, TARGETS["profile"]) as on_profile:
        assert on_profile.profile is None


async def test_a_module_node_used_after_the_block_raises_draft_closed() -> None:
    client = world()
    async with edit_configuration(client, TARGETS["edge"]) as draft:
        rules = segment_entry(draft.firewall, GLOBAL_NAME).outbound
        assert draft.profile is not None
        held = draft.profile.firewall
    with pytest.raises(DraftClosed):
        _ = rules[0]
    with pytest.raises(DraftClosed):
        _ = held.segments
    with pytest.raises(DraftClosed):
        _ = draft.qos
    with pytest.raises(DraftClosed):
        _ = draft.firewall
