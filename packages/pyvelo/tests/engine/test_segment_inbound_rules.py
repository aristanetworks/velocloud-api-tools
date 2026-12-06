from typing import TYPE_CHECKING, Any, Final

import pytest
from engine_save_support import (
    MODULE_IDS,
    TARGETS,
    in_global,
    plan_module,
    save_module,
    stored_data,
    world,
)
from pyvelo.engine.document import Context, named, plan_edits, read_document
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
                    _rule("global-https", "192.0.2.10"),
                    _rule("global-http", "192.0.2.10", port=80),
                ],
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


def _world(layer: Layer) -> MockVcoClient:
    client = world()
    client.store.rows[MODULE_IDS[layer, FIREWALL]]["data"] = _firewall()
    return client


@pytest.mark.parametrize("layer", ["profile", "edge"])
def test_firewall_segment_inbound_rules_read_and_write_unchanged(layer: Layer) -> None:
    stored = _firewall()
    scope = Scope(layer, FIREWALL)
    document: Any = named(ROOT, stored, scope)
    assert document["segments"][0]["inbound"] == [
        {
            "name": "Publish",
            "match": {
                "destination_ip": "192.0.2.10",
                "destination_port_low": port,
                "destination_port_high": port,
            },
            "action": {"type_": "port_forwarding", "nat": {"lan_ip": "10.0.0.2"}},
        }
        for port in (443, 80)
    ]
    reading = read_document(ROOT, document, stored, ctx=Context(scope))
    assert plan_edits(ROOT, stored, reading, scope) == ()


@pytest.mark.parametrize("layer", ["profile", "edge"])
async def test_an_unrelated_firewall_edit_keeps_the_legacy_and_root_rules(
    layer: Layer,
) -> None:
    client = _world(layer)
    result = await save_module(
        client, TARGETS[layer], FIREWALL, {"syslog_forwarding": True}
    )
    assert result.ok
    assert stored_data(client, layer, FIREWALL) == {
        **_firewall(),
        "syslog_forwarding": True,
    }


@pytest.mark.parametrize("layer", ["profile", "edge"])
async def test_a_segment_and_rule_selector_edit_only_the_selected_inbound_rule(
    layer: Layer,
) -> None:
    client = _world(layer)
    change: Json = in_global(
        "inbound",
        {
            "global-https": {
                "action": {"nat": {"lan_ip": "10.0.0.9"}},
            }
        },
    )
    result = await save_module(client, TARGETS[layer], FIREWALL, change)
    assert result.ok
    expected = _firewall()
    expected["segments"][0]["inbound"][0]["action"]["nat"]["lan_ip"] = "10.0.0.9"
    assert stored_data(client, layer, FIREWALL) == expected
    assert (
        await plan_module(client, TARGETS[layer], FIREWALL, change)
    ).plan.rounds == ()
