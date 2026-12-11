import copy
from typing import TYPE_CHECKING, Any, Final

import pytest
from engine_save_support import (
    MODULE_IDS,
    TARGETS,
    firewall_rule,
    plan_module,
    save_module,
    stored_data,
    updates,
    world,
)
from pyvelo.engine.document import named
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import ABSENT
from pyvelo.engine.paths import FieldStep, ItemStep
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.testing import MockVcoClient
from segment_helpers import GLOBAL, GUEST, descriptor

if TYPE_CHECKING:
    from pyvelo.engine.json import Json

FIREWALL: Final = "firewall"
ROOT = schema_of(MODULE_ROOTS[FIREWALL])


def _rule(key: str, address: str, *, port: int = 443) -> dict[str, Any]:
    return {
        "name": "Publish",
        "ruleLogicalId": key,
        "match": {"dip": address, "dport_low": port, "dport_high": port},
        "action": {"type": "port_forwarding", "nat": {"lan_ip": "10.0.0.2"}},
    }


def _firewall() -> dict[str, Any]:
    return {
        "segments": [
            {
                "segment": descriptor(GLOBAL),
                "inbound": [
                    {
                        **_rule("global-https", "192.0.2.10"),
                        "opaque": {"value": [1, None]},
                    },
                    _rule("global-http", "192.0.2.10", port=80),
                ],
                "outbound": [firewall_rule("Allow", "a")],
            },
            {
                "segment": descriptor(GUEST),
                "inbound": [_rule("guest-https", "192.0.2.20")],
            },
        ],
        "inbound": [_rule("root-https", "192.0.2.30")],
        "inboundV6": [
            {
                "name": "Publish",
                "ruleLogicalId": "root-v6-https",
                "match": {"dipV6": "2001:db8::10", "dport_low": 443, "dport_high": 443},
                "action": {
                    "type": "port_forwarding",
                    "nat": {"lan_ip": "2001:db8::20"},
                },
            },
        ],
    }


def _world(layer: Layer, stored: dict[str, Any]) -> MockVcoClient:
    client = world()
    client.store.rows[MODULE_IDS[layer, FIREWALL]]["data"] = stored
    return client


@pytest.mark.parametrize("layer", ["profile", "edge"])
async def test_editable_export_omits_nested_inbound_and_replays_without_writes(
    layer: Layer,
) -> None:
    stored = _firewall()
    held = world().store.rows[MODULE_IDS["profile", FIREWALL]]["data"]
    profile = held if layer == "edge" else ABSENT
    document: Any = named(ROOT, stored, Scope(layer, FIREWALL), profile=profile)
    assert len(document["segments"]) == len(stored["segments"])
    assert all("inbound" not in segment for segment in document["segments"])
    assert document["inbound"][0]["match"]["destination_ip"] == "192.0.2.30"
    assert document["inbound_v6"][0]["match"]["destination_ip_v6"] == "2001:db8::10"
    planned = await plan_module(
        _world(layer, stored), TARGETS[layer], FIREWALL, document
    )
    assert not refusals(planned.plan.findings)
    assert planned.plan.rounds == ()


@pytest.mark.parametrize("layer", ["profile", "edge"])
@pytest.mark.parametrize("empty", [False, True])
async def test_explicit_nested_inbound_is_refused_before_any_write(
    layer: Layer,
    *,
    empty: bool,
) -> None:
    stored = _firewall()
    client = _world(layer, stored)
    segment: dict[str, Json] = (
        {"inbound": []}
        if empty
        else {
            "inbound": {"global-https": {"logging_enabled": True}},
            "firewall_logging_enabled": True,
        }
    )
    change: Json = {"segments": {GLOBAL[1]: segment}}
    result = await save_module(client, TARGETS[layer], FIREWALL, change)
    assert not result.ok
    (finding,) = refusals(result.findings)
    assert finding.rule == "unknown_key"
    assert finding.path.steps == (
        FieldStep("segments"),
        ItemStep(GLOBAL[1]),
        FieldStep("inbound"),
    )
    assert updates(client) == []


@pytest.mark.parametrize("layer", ["profile", "edge"])
async def test_edit_on_same_segment_preserves_unknown_inbound_and_absent_root_lists(
    layer: Layer,
) -> None:
    expected = _firewall()
    del expected["inbound"], expected["inboundV6"]
    client = _world(layer, copy.deepcopy(expected))
    result = await save_module(
        client,
        TARGETS[layer],
        FIREWALL,
        {"segments": {GLOBAL[1]: {"firewall_logging_enabled": True}}},
    )
    assert result.ok, result.findings
    expected["segments"][0]["firewall_logging_enabled"] = True
    (update,) = updates(client)
    assert update["_update"]["data"] == expected
    assert stored_data(client, layer, FIREWALL) == expected


@pytest.mark.parametrize("layer", ["profile", "edge"])
async def test_root_rule_edits_by_logical_id_preserve_segment_rules(
    layer: Layer,
) -> None:
    expected = _firewall()
    client = _world(layer, _firewall())
    change: Json = {
        "inbound": {"root-https": {"action": {"nat": {"lan_ip": "10.0.0.9"}}}},
        "inboundV6": {"root-v6-https": {"action": {"nat": {"lan_ip": "2001:db8::99"}}}},
    }
    result = await save_module(client, TARGETS[layer], FIREWALL, change)
    assert result.ok, result.findings
    expected["inbound"][0]["action"]["nat"]["lan_ip"] = "10.0.0.9"
    expected["inboundV6"][0]["action"]["nat"]["lan_ip"] = "2001:db8::99"
    (update,) = updates(client)
    assert update["_update"]["data"] == expected
    assert stored_data(client, layer, FIREWALL) == expected
    planned = await plan_module(client, TARGETS[layer], FIREWALL, change)
    assert not refusals(planned.plan.findings)
    assert planned.plan.rounds == ()
